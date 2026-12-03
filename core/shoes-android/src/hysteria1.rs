#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;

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

const SETUP_TIMEOUT: Duration = Duration::from_secs(15);

fn default_up_mbps() -> u64 {
    10
}

fn default_down_mbps() -> u64 {
    50
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria1ClientConfig {
    #[serde(default = "default_empty_secret")]
    pub auth: Secret,
    #[serde(default = "default_up_mbps")]
    pub up_mbps: u64,
    #[serde(default = "default_down_mbps")]
    pub down_mbps: u64,
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
}

fn default_empty_secret() -> Secret {
    Secret(String::new())
}

impl Hysteria1ClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.up_mbps == 0 || self.down_mbps == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria v1 up_mbps and down_mbps must be >= 1",
            ));
        }
        if self.auth.0.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria v1 auth exceeds 65535 bytes",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria1ServerConfig {
    #[serde(default)]
    pub auth: String,
    #[serde(default = "default_down_mbps")]
    pub up_mbps: u64,
    #[serde(default = "default_down_mbps")]
    pub down_mbps: u64,
}

impl Hysteria1ServerConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.up_mbps == 0 || self.down_mbps == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria v1 server bandwidth must be >= 1",
            ));
        }
        Ok(())
    }
}

pub(crate) async fn authenticate(
    connection: &quinn::Connection,
    config: &Hysteria1ClientConfig,
) -> io::Result<AbortOnDropHandle<()>> {
    let (mut send, mut recv) = timeout(SETUP_TIMEOUT, connection.open_bi())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 control stream timed out"))?
        .map_err(io::Error::other)?;

    let send_bps = config.up_mbps.saturating_mul(125_000);
    let recv_bps = config.down_mbps.saturating_mul(125_000);
    let auth_bytes = config.auth.0.as_bytes();

    let mut hello = BytesMut::with_capacity(8 + 8 + 2 + auth_bytes.len());
    hello.put_u64(send_bps);
    hello.put_u64(recv_bps);
    hello.put_u16(auth_bytes.len() as u16);
    hello.extend_from_slice(auth_bytes);

    timeout(SETUP_TIMEOUT, send.write_all(&hello))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 ClientHello write timed out"))?
        .map_err(io::Error::other)?;

    let mut head = [0u8; 1 + 8 + 8 + 2];
    timeout(SETUP_TIMEOUT, recv.read_exact(&mut head))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 ServerHello read timed out"))?
        .map_err(io::Error::other)?;
    let ok = head[0] != 0;
    let msg_len = u16::from_be_bytes([head[17], head[18]]) as usize;
    let mut msg_bytes = vec![0u8; msg_len];
    if msg_len > 0 {
        timeout(SETUP_TIMEOUT, recv.read_exact(&mut msg_bytes))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 ServerHello message timed out"))?
            .map_err(io::Error::other)?;
    }
    if !ok {
        let msg = String::from_utf8_lossy(&msg_bytes);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("Hysteria v1 auth rejected: {msg}"),
        ));
    }

    // Keep the control stream alive for the session's lifetime.
    let task = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        let _send = send;
        let mut sink = [0u8; 64];
        while let Ok(Some(_)) = recv.read(&mut sink).await {}
    }));
    Ok(task)
}

fn format_host(location: &NetLocation) -> String {
    match location.address() {
        Address::Ipv4(ip) => ip.to_string(),
        Address::Ipv6(ip) => ip.to_string(),
        Address::Hostname(host) => host.clone(),
    }
}

pub(crate) async fn connect_tcp(
    connection: &quinn::Connection,
    owner: Arc<dyn Send + Sync>,
    target: &ResolvedLocation,
) -> io::Result<TcpClientSetupResult> {
    let host = format_host(target.location());
    let host_bytes = host.as_bytes();
    if host_bytes.len() > u16::MAX as usize {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Hysteria v1 host too long"));
    }

    let (mut send, mut recv) = timeout(SETUP_TIMEOUT, connection.open_bi())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 TCP open_bi timed out"))?
        .map_err(io::Error::other)?;

    let mut req = BytesMut::with_capacity(1 + 2 + host_bytes.len() + 2);
    req.put_u8(0); // TCP
    req.put_u16(host_bytes.len() as u16);
    req.extend_from_slice(host_bytes);
    req.put_u16(target.location().port());

    timeout(SETUP_TIMEOUT, send.write_all(&req))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 ClientRequest write timed out"))?
        .map_err(io::Error::other)?;

    let mut resp_head = [0u8; 1 + 4 + 2];
    timeout(SETUP_TIMEOUT, recv.read_exact(&mut resp_head))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 ServerResponse timed out"))?
        .map_err(io::Error::other)?;
    let ok = resp_head[0] != 0;
    let msg_len = u16::from_be_bytes([resp_head[5], resp_head[6]]) as usize;
    let mut msg_bytes = vec![0u8; msg_len];
    if msg_len > 0 {
        timeout(SETUP_TIMEOUT, recv.read_exact(&mut msg_bytes))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 ServerResponse msg timed out"))?
            .map_err(io::Error::other)?;
    }
    if !ok {
        let msg = String::from_utf8_lossy(&msg_bytes);
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Hysteria v1 TCP connect rejected: {msg}"),
        ));
    }

    Ok(TcpClientSetupResult {
        client_stream: Box::new(QuicStream::from(send, recv).with_owner(owner)),
        early_data: None,
    })
}

pub(crate) struct Hysteria1UdpStream {
    connection: quinn::Connection,
    _owner: Arc<dyn Send + Sync>,
    _session_task: AbortOnDropHandle<()>,
    session_id: u32,
    host: String,
    port: u16,
    next_msg_id: u16,
    rx: tokio::sync::mpsc::Receiver<Bytes>,
}

impl Hysteria1UdpStream {
    pub(crate) async fn open(
        connection: &quinn::Connection,
        owner: Arc<dyn Send + Sync>,
        target: NetLocation,
    ) -> io::Result<Self> {
        let (mut send, mut recv) = timeout(SETUP_TIMEOUT, connection.open_bi())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 UDP open_bi timed out"))?
            .map_err(io::Error::other)?;

        let mut req = BytesMut::with_capacity(5);
        req.put_u8(1); // UDP
        req.put_u16(0);
        req.put_u16(0);
        timeout(SETUP_TIMEOUT, send.write_all(&req))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 UDP request timed out"))?
            .map_err(io::Error::other)?;

        let mut resp_head = [0u8; 7];
        timeout(SETUP_TIMEOUT, recv.read_exact(&mut resp_head))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 UDP response timed out"))?
            .map_err(io::Error::other)?;
        let ok = resp_head[0] != 0;
        let session_id = u32::from_be_bytes([resp_head[1], resp_head[2], resp_head[3], resp_head[4]]);
        let msg_len = u16::from_be_bytes([resp_head[5], resp_head[6]]) as usize;
        if msg_len > 0 {
            let mut msg = vec![0u8; msg_len];
            recv.read_exact(&mut msg).await.map_err(io::Error::other)?;
            if !ok {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("Hysteria v1 UDP rejected: {}", String::from_utf8_lossy(&msg)),
                ));
            }
        } else if !ok {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Hysteria v1 UDP rejected",
            ));
        }

        let (tx, rx) = tokio::sync::mpsc::channel(128);
        let conn_rx = connection.clone();
        let session_task = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
            let _hold = (send, recv);
            while let Ok(dgram) = conn_rx.read_datagram().await {
                if dgram.len() < 4 + 2 {
                    continue;
                }
                let sid = u32::from_be_bytes([dgram[0], dgram[1], dgram[2], dgram[3]]);
                if sid != session_id {
                    continue;
                }
                let hlen = u16::from_be_bytes([dgram[4], dgram[5]]) as usize;
                let data_len_off = 6 + hlen + 2 + 2 + 1 + 1;
                if dgram.len() < data_len_off + 2 {
                    continue;
                }
                let dlen = u16::from_be_bytes([dgram[data_len_off], dgram[data_len_off + 1]]) as usize;
                let payload_start = data_len_off + 2;
                if dgram.len() >= payload_start + dlen {
                    let _ = tx.try_send(dgram.slice(payload_start..payload_start + dlen));
                }
            }
        }));

        Ok(Self {
            connection: connection.clone(),
            _owner: owner,
            _session_task: session_task,
            session_id,
            host: format_host(&target),
            port: target.port(),
            next_msg_id: 1,
            rx,
        })
    }
}

impl AsyncReadMessage for Hysteria1UdpStream {
    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(data)) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWriteMessage for Hysteria1UdpStream {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<()>> {
        let data_len: u16 = buf.len().try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Hysteria v1 UDP packet too large")
        })?;
        let msg_id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1).max(1);
        let host_bytes = self.host.as_bytes();

        let mut frame = BytesMut::with_capacity(4 + 2 + host_bytes.len() + 2 + 2 + 2 + 2 + buf.len());
        frame.put_u32(self.session_id);
        frame.put_u16(host_bytes.len() as u16);
        frame.extend_from_slice(host_bytes);
        frame.put_u16(self.port);
        frame.put_u16(msg_id);
        frame.put_u8(0); // frag_id
        frame.put_u8(1); // frag_count
        frame.put_u16(data_len);
        frame.extend_from_slice(buf);

        self.connection
            .send_datagram(frame.freeze())
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for Hysteria1UdpStream {
    fn poll_flush_message(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncShutdownMessage for Hysteria1UdpStream {
    fn poll_shutdown_message(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for Hysteria1UdpStream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for Hysteria1UdpStream {}

#[cfg(feature = "test-servers")]
pub(crate) async fn start_hysteria1_server(
    bind_address: SocketAddr,
    quic_server_config: Arc<dyn quinn::crypto::ServerConfig>,
    config: Hysteria1ServerConfig,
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

    let config = Arc::new(config);
    let mut handles = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let config = config.clone();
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
                let config = config.clone();
                let selector = selector.clone();
                let resolver = resolver.clone();
                tasks.spawn(async move {
                    if let Ok(connecting) = incoming.accept()
                        && let Ok(conn) = connecting.await
                    {
                        let _ = serve_hysteria1_connection(conn, config, selector, resolver).await;
                    }
                });
            }
        }));
    }
    Ok(handles)
}

#[cfg(feature = "test-servers")]
async fn serve_hysteria1_connection(
    connection: quinn::Connection,
    config: Arc<Hysteria1ServerConfig>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    let (mut ctrl_send, mut ctrl_recv) = timeout(SETUP_TIMEOUT, connection.accept_bi())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 control accept timed out"))?
        .map_err(io::Error::other)?;

    let mut head = [0u8; 18];
    timeout(SETUP_TIMEOUT, ctrl_recv.read_exact(&mut head))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 ClientHello timed out"))?
        .map_err(io::Error::other)?;
    let auth_len = u16::from_be_bytes([head[16], head[17]]) as usize;
    let mut auth = vec![0u8; auth_len];
    if auth_len > 0 {
        timeout(SETUP_TIMEOUT, ctrl_recv.read_exact(&mut auth))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 auth read timed out"))?
            .map_err(io::Error::other)?;
    }

    let ok = config.auth.is_empty() || bool::from(auth.as_slice().ct_eq(config.auth.as_bytes()));
    let mut resp = BytesMut::with_capacity(32);
    resp.put_u8(if ok { 1 } else { 0 });
    resp.put_u64(config.up_mbps.saturating_mul(125_000));
    resp.put_u64(config.down_mbps.saturating_mul(125_000));
    let msg: &[u8] = if ok { b"OK" } else { b"auth failed" };
    resp.put_u16(msg.len() as u16);
    resp.extend_from_slice(msg);
    ctrl_send.write_all(&resp).await.map_err(io::Error::other)?;
    if !ok {
        connection.close(1u32.into(), b"auth failed");
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Hysteria v1 auth failed"));
    }

    let peer_addr = connection.remote_address();
    let _ctrl_hold = (ctrl_send, ctrl_recv);
    loop {
        let Ok((send, recv)) = connection.accept_bi().await else {
            break;
        };
        let selector = selector.clone();
        let resolver = resolver.clone();
        crate::network_tasks::spawn(async move {
            let _ = handle_hysteria1_stream(send, recv, peer_addr, selector, resolver).await;
        });
    }
    Ok(())
}

#[cfg(feature = "test-servers")]
async fn handle_hysteria1_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer_addr: SocketAddr,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    let mut head = [0u8; 3];
    recv.read_exact(&mut head).await.map_err(io::Error::other)?;
    let is_udp = head[0] != 0;
    let host_len = u16::from_be_bytes([head[1], head[2]]) as usize;
    let mut host_buf = vec![0u8; host_len];
    if host_len > 0 {
        recv.read_exact(&mut host_buf).await.map_err(io::Error::other)?;
    }
    let mut port_buf = [0u8; 2];
    recv.read_exact(&mut port_buf).await.map_err(io::Error::other)?;
    let port = u16::from_be_bytes(port_buf);

    if is_udp {
        let mut resp = BytesMut::with_capacity(16);
        resp.put_u8(0);
        resp.put_u32(0);
        let msg = b"udp unsupported";
        resp.put_u16(msg.len() as u16);
        resp.extend_from_slice(msg);
        let _ = send.write_all(&resp).await;
        return Ok(());
    }

    let host = std::str::from_utf8(&host_buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Hysteria v1 host"))?;
    let remote_location = NetLocation::new(Address::from(host)?, port);

    let mut resp = BytesMut::with_capacity(7);
    resp.put_u8(1);
    resp.put_u32(0);
    resp.put_u16(0);
    send.write_all(&resp).await.map_err(io::Error::other)?;

    let mut server_stream: Box<dyn AsyncStream> = Box::new(QuicStream::from(send, recv));
    let prepared = PreparedTcp::new(&selector, remote_location, Vec::new())?
        .with_source(Some(peer_addr));
    let route = prepared.route(&mut server_stream, &selector, &resolver).await?;
    let routed = timeout(Duration::from_secs(30), route.connect(&resolver))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria v1 upstream timed out"))??;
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
    let _ = copy_bidirectional_with_sizes(
        &mut server_stream,
        &mut client_stream,
        false,
        false,
        32768,
        32768,
    )
    .await;
    Ok(())
}
