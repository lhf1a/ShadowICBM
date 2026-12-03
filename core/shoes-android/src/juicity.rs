#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncStream, AsyncWriteMessage,
};
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::quic_client::Secret;
use crate::copy_bidirectional::copy_bidirectional_with_sizes;
use crate::quic_stream::QuicStream;
use crate::resolver::Resolver;
use crate::tcp::ingress::PreparedTcp;
use crate::tcp::tcp_handler::TcpClientSetupResult;
use crate::util::write_all;

const JUICITY_VERSION: u8 = 0x00;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const NET_TCP: u8 = 0x01;
const NET_UDP: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const SETUP_TIMEOUT: Duration = Duration::from_secs(15);
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JuicityClientConfig {
    pub uuid: Secret,
    pub password: Secret,
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
}

fn default_true() -> bool {
    true
}

impl JuicityClientConfig {
    pub fn uuid_bytes(&self) -> io::Result<[u8; 16]> {
        if !matches!(self.uuid.0.len(), 32 | 36) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Juicity requires a hexadecimal UUID",
            ));
        }
        uuid::Uuid::parse_str(&self.uuid.0)
            .map(|id| *id.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Juicity UUID"))
    }

    pub fn validate(&self) -> io::Result<()> {
        self.uuid_bytes()?;
        if self.password.0.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Juicity password must not be empty",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JuicityServerConfig {
    pub uuid: String,
    pub password: String,
}

impl JuicityServerConfig {
    pub fn validate(&self) -> io::Result<()> {
        uuid::Uuid::parse_str(&self.uuid)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Juicity UUID"))?;
        if self.password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Juicity password must not be empty",
            ));
        }
        Ok(())
    }
}

fn encode_trojanc_addr(location: &NetLocation, out: &mut BytesMut) -> io::Result<()> {
    match location.address() {
        Address::Ipv4(ip) => {
            out.put_u8(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ipv6(ip) => {
            out.put_u8(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
        Address::Hostname(host) => {
            let len: u8 = host.len().try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Juicity hostname exceeds 255 bytes",
                )
            })?;
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty Juicity hostname",
                ));
            }
            out.put_u8(ATYP_DOMAIN);
            out.put_u8(len);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.put_u16(location.port());
    Ok(())
}

async fn read_trojanc_addr<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<NetLocation> {
    let atyp = reader.read_u8().await?;
    let addr = match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 4];
            reader.read_exact(&mut buf).await?;
            Address::Ipv4(Ipv4Addr::from(buf))
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 16];
            reader.read_exact(&mut buf).await?;
            Address::Ipv6(Ipv6Addr::from(buf))
        }
        ATYP_DOMAIN => {
            let len = reader.read_u8().await? as usize;
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty Juicity domain",
                ));
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await?;
            let host = std::str::from_utf8(&buf).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in Juicity host")
            })?;
            Address::from(host)?
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid Juicity address type 0x{atyp:02x}"),
            ));
        }
    };
    let port = reader.read_u16().await?;
    Ok(NetLocation::new(addr, port))
}

fn parse_trojanc_addr_slice(buf: &[u8]) -> io::Result<Option<usize>> {
    if buf.is_empty() {
        return Ok(None);
    }
    let need = match buf[0] {
        ATYP_IPV4 => 1 + 4 + 2,
        ATYP_IPV6 => 1 + 16 + 2,
        ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let dlen = buf[1] as usize;
            if dlen == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty Juicity UDP domain",
                ));
            }
            2 + dlen + 2
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid Juicity UDP address type 0x{other:02x}"),
            ));
        }
    };
    if buf.len() < need {
        Ok(None)
    } else {
        Ok(Some(need))
    }
}

pub(crate) async fn authenticate(
    connection: &quinn::Connection,
    config: &JuicityClientConfig,
) -> io::Result<()> {
    let uuid = config.uuid_bytes()?;
    let mut token = [0u8; 32];
    connection
        .export_keying_material(&mut token, &uuid, config.password.0.as_bytes())
        .map_err(|_| io::Error::other("Juicity TLS exporter failed"))?;
    let mut frame = BytesMut::with_capacity(2 + 16 + 32);
    frame.put_u8(JUICITY_VERSION);
    frame.put_u8(CMD_AUTHENTICATE);
    frame.extend_from_slice(&uuid);
    frame.extend_from_slice(&token);

    let mut uni = timeout(SETUP_TIMEOUT, connection.open_uni()).await??;
    timeout(SETUP_TIMEOUT, uni.write_all(&frame)).await??;
    uni.finish().map_err(io::Error::other)?;
    Ok(())
}

pub(crate) async fn connect_tcp(
    connection: &quinn::Connection,
    owner: Arc<dyn Send + Sync>,
    target: &ResolvedLocation,
) -> io::Result<TcpClientSetupResult> {
    let mut header = BytesMut::with_capacity(32);
    header.put_u8(JUICITY_VERSION);
    header.put_u8(CMD_CONNECT);
    header.put_u8(NET_TCP);
    encode_trojanc_addr(target.location(), &mut header)?;

    let (mut send, recv) = timeout(SETUP_TIMEOUT, connection.open_bi()).await??;
    timeout(SETUP_TIMEOUT, send.write_all(&header)).await??;
    Ok(TcpClientSetupResult {
        client_stream: Box::new(QuicStream::from(send, recv).with_owner(owner)),
        early_data: None,
    })
}

pub(crate) struct JuicityUdpStream {
    stream: Box<dyn AsyncStream>,
    target: NetLocation,
    in_buf: BytesMut,
    out_buf: BytesMut,
}

impl JuicityUdpStream {
    pub(crate) async fn open(
        connection: &quinn::Connection,
        owner: Arc<dyn Send + Sync>,
        target: NetLocation,
    ) -> io::Result<Self> {
        let mut header = BytesMut::with_capacity(32);
        header.put_u8(JUICITY_VERSION);
        header.put_u8(CMD_PACKET);
        header.put_u8(NET_UDP);
        encode_trojanc_addr(&target, &mut header)?;

        let (mut send, recv) = timeout(SETUP_TIMEOUT, connection.open_bi()).await??;
        timeout(SETUP_TIMEOUT, send.write_all(&header)).await??;
        Ok(Self {
            stream: Box::new(QuicStream::from(send, recv).with_owner(owner)),
            target,
            in_buf: BytesMut::with_capacity(8192),
            out_buf: BytesMut::with_capacity(4096),
        })
    }
}

impl AsyncPing for JuicityUdpStream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncReadMessage for JuicityUdpStream {
    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(addr_len) = parse_trojanc_addr_slice(&self.in_buf)? {
                if self.in_buf.len() >= addr_len + 2 {
                    let payload_len =
                        u16::from_be_bytes([self.in_buf[addr_len], self.in_buf[addr_len + 1]])
                            as usize;
                    if self.in_buf.len() >= addr_len + 2 + payload_len {
                        self.in_buf.advance(addr_len + 2);
                        let payload = self.in_buf.split_to(payload_len);
                        let copy_len = payload.len().min(buf.remaining());
                        buf.put_slice(&payload[..copy_len]);
                        return Poll::Ready(Ok(()));
                    }
                }
            }
            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.stream).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if rbuf.filled().is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.in_buf.extend_from_slice(rbuf.filled());
                }
            }
        }
    }
}

impl AsyncWriteMessage for JuicityUdpStream {
    fn poll_write_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.out_buf.is_empty() {
            match Pin::new(&mut this.stream).poll_write(cx, &this.out_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Juicity UDP stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.out_buf.advance(n),
            }
        }
        let len: u16 = buf.len().try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Juicity UDP datagram too large")
        })?;
        let mut frame = BytesMut::with_capacity(32 + buf.len());
        encode_trojanc_addr(&this.target, &mut frame)?;
        frame.put_u16(len);
        frame.extend_from_slice(buf);
        this.out_buf = frame;
        while !this.out_buf.is_empty() {
            match Pin::new(&mut this.stream).poll_write(cx, &this.out_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Juicity UDP stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.out_buf.advance(n),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for JuicityUdpStream {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.out_buf.is_empty() {
            match Pin::new(&mut this.stream).poll_write(cx, &this.out_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Juicity UDP stream closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.out_buf.advance(n),
            }
        }
        Pin::new(&mut this.stream).poll_flush(cx)
    }
}

impl AsyncShutdownMessage for JuicityUdpStream {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncMessageStream for JuicityUdpStream {}

#[cfg(feature = "test-servers")]
pub(crate) async fn start_juicity_server(
    bind_address: SocketAddr,
    quic_server_config: Arc<dyn quinn::crypto::ServerConfig>,
    uuid: [u8; 16],
    password: Arc<str>,
    client_proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    num_endpoints: usize,
) -> io::Result<Vec<JoinHandle<()>>> {
    let mut server_config = quinn::ServerConfig::with_crypto(quic_server_config);
    let memory_bytes = crate::resources::configure_quic(&mut server_config, 256, 32);
    let endpoints = crate::listener_tasks::QuicListener::bind_all(
        bind_address,
        server_config,
        num_endpoints,
        memory_bytes,
    )?;

    let mut handles = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let password = password.clone();
        let selector = client_proxy_selector.clone();
        let resolver = resolver.clone();
        handles.push(crate::network_tasks::spawn(async move {
            let mut tasks = crate::listener_tasks::ListenerTasks::immediate();
            loop {
                let incoming = tokio::select! {
                    incoming = endpoint.accept() => incoming,
                    _ = tasks.join_next(), if !tasks.is_empty() => continue,
                };
                let Some(incoming) = incoming else { break };
                let password = password.clone();
                let selector = selector.clone();
                let resolver = resolver.clone();
                tasks.spawn(async move {
                    if let Ok(connecting) = incoming.accept()
                        && let Ok(conn) = connecting.await
                    {
                        let _ = serve_connection(conn, uuid, password, selector, resolver).await;
                    }
                });
            }
        }));
    }
    Ok(handles)
}

#[cfg(feature = "test-servers")]
async fn serve_connection(
    connection: quinn::Connection,
    expected_uuid: [u8; 16],
    password: Arc<str>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    let mut auth_stream = timeout(AUTH_TIMEOUT, connection.accept_uni())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Juicity auth timed out"))?
        .map_err(io::Error::other)?;
    let mut auth_buf = [0u8; 2 + 16 + 32];
    timeout(AUTH_TIMEOUT, auth_stream.read_exact(&mut auth_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Juicity auth read timed out"))?
        .map_err(io::Error::other)?;
    if auth_buf[0] != JUICITY_VERSION || auth_buf[1] != CMD_AUTHENTICATE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Juicity auth header",
        ));
    }
    let mut expected_token = [0u8; 32];
    connection
        .export_keying_material(&mut expected_token, &expected_uuid, password.as_bytes())
        .map_err(|_| io::Error::other("Juicity server TLS exporter failed"))?;
    let ok = bool::from(
        auth_buf[2..18].ct_eq(&expected_uuid) & auth_buf[18..50].ct_eq(&expected_token),
    );
    if !ok {
        connection.close(1u32.into(), b"auth failed");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Juicity authentication failed",
        ));
    }

    let peer_addr = connection.remote_address();
    loop {
        let Ok((send, recv)) = connection.accept_bi().await else {
            break;
        };
        let selector = selector.clone();
        let resolver = resolver.clone();
        crate::network_tasks::spawn(async move {
            let _ = handle_bi_stream(send, recv, peer_addr, selector, resolver).await;
        });
    }
    Ok(())
}

#[cfg(feature = "test-servers")]
async fn handle_bi_stream(
    send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer_addr: SocketAddr,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    let mut head = [0u8; 3];
    recv.read_exact(&mut head).await.map_err(io::Error::other)?;
    if head[0] != JUICITY_VERSION || head[1] != CMD_CONNECT || head[2] != NET_TCP {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported Juicity stream command",
        ));
    }
    let remote_location = read_trojanc_addr(&mut recv).await?;
    let mut server_stream: Box<dyn AsyncStream> = Box::new(QuicStream::from(send, recv));

    let prepared = PreparedTcp::new(&selector, remote_location.clone(), Vec::new())?
        .with_source(Some(peer_addr));
    let route = prepared.route(&mut server_stream, &selector, &resolver).await?;
    let routed = timeout(Duration::from_secs(30), route.connect(&resolver))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Juicity upstream timed out"))??;
    let Some(TcpClientSetupResult {
        mut client_stream,
        early_data,
    }) = routed.setup
    else {
        crate::util::shutdown_stream(&mut server_stream).await;
        return Ok(());
    };
    if let Some(data) = early_data {
        write_all(&mut server_stream, &data).await?;
        server_stream.flush().await?;
    }
    if !routed.prefix.is_empty() {
        write_all(&mut client_stream, &routed.prefix).await?;
        client_stream.flush().await?;
    }
    let _ = copy_bidirectional_with_sizes(&mut server_stream, &mut client_stream, false, false, 32768, 32768).await;
    Ok(())
}
