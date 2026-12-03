#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{Method, Request, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;

use crate::address::{NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::tun::TunResourceLimits;
use crate::copy_bidirectional::copy_bidirectional_with_sizes;
use crate::ip_stack::driver::{PacketStack, StackHandle};
use crate::ip_stack::packet::PacketBuffer;
use crate::resolver::{Resolver, resolve_addresses};
use crate::tcp::ingress::PreparedTcp;
use crate::tcp::tcp_handler::TcpClientSetupResult;
use crate::util::write_all;

const SETUP_TIMEOUT: Duration = Duration::from_secs(15);
const CAPSULE_DATAGRAM: u64 = 0x00;
const CONTEXT_IP_PACKET: u64 = 0x00;

fn default_uri_path() -> String {
    "/".to_owned()
}

fn default_mtu() -> u16 {
    1280
}

fn default_addresses() -> Vec<String> {
    vec!["172.16.0.2/32".to_owned(), "2606:4700:110:8000::2/128".to_owned()]
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MasqueClientConfig {
    #[serde(default = "default_uri_path")]
    pub uri_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    #[serde(default = "default_addresses")]
    pub addresses: Vec<String>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl MasqueClientConfig {
    pub fn parsed_ips(&self) -> io::Result<Vec<IpAddr>> {
        let mut out = Vec::with_capacity(self.addresses.len().max(1));
        for raw in &self.addresses {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ip_part = trimmed.split('/').next().unwrap_or(trimmed).trim();
            let ip: IpAddr = ip_part.parse().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid MASQUE local address: {trimmed}"),
                )
            })?;
            out.push(ip);
        }
        if out.is_empty() {
            out.push(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)));
        }
        Ok(out)
    }

    pub fn validate(&self) -> io::Result<()> {
        if !self.uri_path.starts_with('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MASQUE uri_path must start with '/'",
            ));
        }
        if !(576..=1500).contains(&self.mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MASQUE MTU must be between 576 and 1500",
            ));
        }
        if self.username.is_none() && self.password.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MASQUE password requires username",
            ));
        }
        self.parsed_ips()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MasqueServerConfig {
    #[serde(default = "default_uri_path")]
    pub uri_path: String,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl MasqueServerConfig {
    pub fn validate(&self) -> io::Result<()> {
        if !self.uri_path.starts_with('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MASQUE server uri_path must start with '/'",
            ));
        }
        if !(576..=1500).contains(&self.mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MASQUE server MTU must be between 576 and 1500",
            ));
        }
        Ok(())
    }
}

/// Generates a self-signed PEM certificate from an existing PEM or raw Base64 PKCS#8 private key
/// so Cloudflare WARP MASQUE mTLS clients can authenticate with only a private key.
pub(crate) fn ensure_client_cert_for_key(key_input: &str) -> io::Result<(String, String)> {
    let trimmed = key_input.trim();
    let key_pem = if trimmed.starts_with("-----BEGIN") {
        trimmed.to_owned()
    } else {
        let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let der = BASE64.decode(&cleaned).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid MASQUE Base64 private key")
        })?;
        let b64 = BASE64.encode(der);
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        pem
    };
    let key_pair = rcgen::KeyPair::from_pem(&key_pem)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid MASQUE private key: {e}")))?;
    let params = rcgen::CertificateParams::new(vec!["masque.client".to_owned()])
        .map_err(io::Error::other)?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| io::Error::other(format!("failed to self-sign MASQUE client cert: {e}")))?;
    Ok((cert.pem(), key_pem))
}

fn encode_varint(val: u64, out: &mut BytesMut) {
    if val < (1 << 6) {
        out.put_u8(val as u8);
    } else if val < (1 << 14) {
        out.put_u16((val as u16) | 0x4000);
    } else if val < (1 << 30) {
        out.put_u32((val as u32) | 0x8000_0000);
    } else {
        out.put_u64(val | 0xc000_0000_0000_0000);
    }
}

fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    if buf.is_empty() {
        return None;
    }
    let prefix = buf[0] >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return None;
    }
    let mut val = (buf[0] & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

fn encode_h3_datagram(quarter_stream_id: u64, ip_packet: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(10 + ip_packet.len());
    encode_varint(quarter_stream_id, &mut out);
    encode_varint(CONTEXT_IP_PACKET, &mut out);
    out.extend_from_slice(ip_packet);
    out.freeze()
}

fn decode_h3_datagram(frame: &[u8], expected_qsid: u64) -> Option<&[u8]> {
    let (qsid, n1) = decode_varint(frame)?;
    if qsid != expected_qsid {
        return None;
    }
    let (ctx, n2) = decode_varint(&frame[n1..])?;
    if ctx != CONTEXT_IP_PACKET {
        return None;
    }
    let payload = &frame[n1 + n2..];
    if payload.is_empty() {
        None
    } else {
        Some(payload)
    }
}

fn encode_datagram_capsule(ip_packet: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(16 + ip_packet.len());
    encode_varint(CAPSULE_DATAGRAM, &mut out);
    encode_varint(1 + ip_packet.len() as u64, &mut out);
    encode_varint(CONTEXT_IP_PACKET, &mut out);
    out.extend_from_slice(ip_packet);
    out.freeze()
}

fn parse_capsule_packets(buf: &mut BytesMut, out_packets: &mut Vec<Vec<u8>>) {
    loop {
        let Some((cap_type, n1)) = decode_varint(buf) else {
            break;
        };
        let Some((cap_len, n2)) = decode_varint(&buf[n1..]) else {
            break;
        };
        let header_len = n1 + n2;
        let total = header_len.saturating_add(cap_len as usize);
        if buf.len() < total {
            break;
        }
        let payload = &buf[header_len..total];
        if cap_type == CAPSULE_DATAGRAM {
            if let Some((ctx, n3)) = decode_varint(payload)
                && ctx == CONTEXT_IP_PACKET
                && payload.len() > n3
            {
                out_packets.push(payload[n3..].to_vec());
            }
        }
        buf.advance(total);
    }
}

fn rewrite_ip_packet_for_stack(packet: &[u8]) -> Option<PacketBuffer> {
    if packet.is_empty() {
        return None;
    }
    let version = packet[0] >> 4;
    if (version == 4 && packet.len() >= 20) || (version == 6 && packet.len() >= 40) {
        Some(PacketBuffer::copy_from_slice(packet))
    } else {
        None
    }
}

pub(crate) struct MasqueSession {
    pub handle: StackHandle,
    pub addresses: Vec<IpAddr>,
    _stack: PacketStack,
    _tasks: Vec<AbortOnDropHandle<()>>,
}

pub(crate) async fn open_session(
    connection: &quinn::Connection,
    config: &MasqueClientConfig,
    fallback_authority: &str,
) -> io::Result<MasqueSession> {
    let addresses = config.parsed_ips()?;

    let (mut driver, mut sender) = h3::client::builder()
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_field_section_size(16 * 1024)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(io::Error::other)?;

    let hold_sender = sender.clone();
    let driver_task = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        let _hold = hold_sender;
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    }));

    let authority = config
        .authority
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_authority);
    let uri = format!("https://{authority}{}", config.uri_path);
    let mut builder = Request::builder()
        .method(Method::CONNECT)
        .uri(&uri)
        .header("capsule-protocol", "?1");
    if let Some(token) = &config.token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    } else if let Some(user) = &config.username {
        let pass = config.password.as_deref().unwrap_or("");
        let encoded = BASE64.encode(format!("{user}:{pass}"));
        builder = builder.header(header::PROXY_AUTHORIZATION, format!("Basic {encoded}"));
    }
    let mut req = builder
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    req.extensions_mut().insert(h3::ext::Protocol::CONNECT_IP);

    let mut req_stream = timeout(SETUP_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MASQUE CONNECT-IP timed out"))?
        .map_err(io::Error::other)?;
    let resp = timeout(SETUP_TIMEOUT, req_stream.recv_response())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MASQUE response timed out"))?
        .map_err(io::Error::other)?;
    if !resp.status().is_success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("MASQUE CONNECT-IP rejected with HTTP {}", resp.status()),
        ));
    }

    let qsid = req_stream.id().into_inner() / 4;
    let (mut h3_send, mut h3_recv) = req_stream.split();

    let mut stack = PacketStack::new(
        addresses.clone(),
        config.mtu,
        false,
        TunResourceLimits::default(),
    )?;
    let handle = stack.handle.clone();
    let stack_input = stack.input.clone();
    let mut stack_output = stack
        .output
        .take()
        .ok_or_else(|| io::Error::other("MASQUE stack missing output queue"))?;

    let conn_tx = connection.clone();
    let egress_task = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        let mut batch = Vec::with_capacity(32);
        loop {
            batch.clear();
            let n = stack_output.recv_batch(&mut batch, 32).await;
            if n == 0 {
                break;
            }
            for pkt in batch.drain(..) {
                let dgram = encode_h3_datagram(qsid, &pkt);
                if conn_tx.max_datagram_size().is_some_and(|max| dgram.len() <= max) {
                    if conn_tx.send_datagram(dgram).is_err() {
                        return;
                    }
                } else {
                    let cap = encode_datagram_capsule(&pkt);
                    if h3_send.send_data(cap).await.is_err() {
                        return;
                    }
                }
            }
        }
    }));

    let conn_rx = connection.clone();
    let stack_input_dgram = stack_input.clone();
    let wake_dgram = handle.wake.clone();
    let dgram_rx_task = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        while let Ok(frame) = conn_rx.read_datagram().await {
            if let Some(ip_slice) = decode_h3_datagram(&frame, qsid)
                && let Some(pkt) = rewrite_ip_packet_for_stack(ip_slice)
            {
                let _ = stack_input_dgram.try_send(pkt);
                wake_dgram.notify();
            }
        }
    }));

    let wake_cap = handle.wake.clone();
    let cap_rx_task = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        let mut cap_buf = BytesMut::with_capacity(4096);
        let mut packets = Vec::new();
        while let Ok(Some(mut chunk)) = h3_recv.recv_data().await {
            while chunk.has_remaining() {
                let bytes = chunk.chunk();
                cap_buf.extend_from_slice(bytes);
                let len = bytes.len();
                chunk.advance(len);
            }
            packets.clear();
            parse_capsule_packets(&mut cap_buf, &mut packets);
            for raw in packets.drain(..) {
                if let Some(pkt) = rewrite_ip_packet_for_stack(&raw) {
                    let _ = stack_input.try_send(pkt);
                    wake_cap.notify();
                }
            }
        }
    }));

    Ok(MasqueSession {
        handle,
        addresses,
        _stack: stack,
        _tasks: vec![driver_task, egress_task, dgram_rx_task, cap_rx_task],
    })
}

async fn resolve_for_masque(
    session: &MasqueSession,
    resolver: &Arc<dyn Resolver>,
    target: &ResolvedLocation,
) -> io::Result<SocketAddr> {
    let addrs = if let Some(addr) = target.resolved_addr() {
        vec![addr]
    } else {
        resolve_addresses(resolver, target.location()).await?
    };
    for mut addr in addrs {
        addr.set_ip(addr.ip().to_canonical());
        if session
            .addresses
            .iter()
            .any(|ip| ip.is_ipv4() == addr.is_ipv4())
        {
            return Ok(addr);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "no destination IP matching MASQUE tunnel address family",
    ))
}

pub(crate) async fn connect_tcp(
    session: &MasqueSession,
    resolver: &Arc<dyn Resolver>,
    target: &ResolvedLocation,
) -> io::Result<TcpClientSetupResult> {
    let dest = resolve_for_masque(session, resolver, target).await?;
    let stream = session.handle.connect(dest).await?;
    Ok(TcpClientSetupResult {
        client_stream: Box::new(stream),
        early_data: None,
    })
}

pub(crate) async fn connect_udp(
    session: &MasqueSession,
    resolver: &Arc<dyn Resolver>,
    target: &ResolvedLocation,
) -> io::Result<Box<dyn AsyncMessageStream>> {
    let dest = resolve_for_masque(session, resolver, target).await?;
    let stream = session.handle.open_udp(dest).await?;
    Ok(Box::new(stream))
}

#[cfg(feature = "test-servers")]
pub(crate) async fn start_masque_server(
    bind_address: SocketAddr,
    quic_server_config: Arc<dyn quinn::crypto::ServerConfig>,
    config: MasqueServerConfig,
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
                        let _ = serve_masque_connection(conn, config, selector, resolver).await;
                    }
                });
            }
        }));
    }
    Ok(handles)
}

#[cfg(feature = "test-servers")]
async fn serve_masque_connection(
    connection: quinn::Connection,
    config: Arc<MasqueServerConfig>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    let mut h3_conn = h3::server::builder()
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_field_section_size(16 * 1024)
        .build(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(io::Error::other)?;

    while let Ok(Some(resolver_req)) = h3_conn.accept().await {
        let Ok((req, mut stream)) = resolver_req.resolve_request().await else {
            continue;
        };
        let is_connect_ip = req.method() == Method::CONNECT
            && req.extensions().get::<h3::ext::Protocol>() == Some(&h3::ext::Protocol::CONNECT_IP);
        if !is_connect_ip {
            let _ = stream
                .send_response(
                    Response::builder()
                        .status(StatusCode::METHOD_NOT_ALLOWED)
                        .body(())
                        .unwrap(),
                )
                .await;
            let _ = stream.finish().await;
            continue;
        }
        if let Some(tok) = &config.token {
            let expected = format!("Bearer {tok}");
            let got = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !bool::from(got.as_bytes().ct_eq(expected.as_bytes())) {
                let _ = stream
                    .send_response(
                        Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .body(())
                            .unwrap(),
                    )
                    .await;
                let _ = stream.finish().await;
                continue;
            }
        } else if let Some(user) = &config.username {
            let pass = config.password.as_deref().unwrap_or("");
            let expected = format!("Basic {}", BASE64.encode(format!("{user}:{pass}")));
            let got = req
                .headers()
                .get(header::PROXY_AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !bool::from(got.as_bytes().ct_eq(expected.as_bytes())) {
                let _ = stream
                    .send_response(
                        Response::builder()
                            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                            .body(())
                            .unwrap(),
                    )
                    .await;
                let _ = stream.finish().await;
                continue;
            }
        }

        if stream
            .send_response(
                Response::builder()
                    .status(StatusCode::OK)
                    .header("capsule-protocol", "?1")
                    .body(())
                    .unwrap(),
            )
            .await
            .is_err()
        {
            continue;
        }

        let qsid = stream.id().into_inner() / 4;
        let conn = connection.clone();
        let selector = selector.clone();
        let resolver = resolver.clone();
        let mtu = config.mtu;
        crate::network_tasks::spawn(async move {
            let _ = run_masque_server_tunnel(conn, qsid, stream, mtu, selector, resolver).await;
        });
    }
    Ok(())
}

#[cfg(feature = "test-servers")]
async fn run_masque_server_tunnel(
    connection: quinn::Connection,
    qsid: u64,
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    mtu: u16,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    let server_ips = vec![
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
    ];
    let mut stack = PacketStack::new(server_ips, mtu, true, TunResourceLimits::default())?;
    let handle = stack.handle.clone();
    let stack_input = stack.input.clone();
    let mut stack_output = stack
        .output
        .take()
        .ok_or_else(|| io::Error::other("MASQUE server stack missing output"))?;
    let mut tcp_rx = stack
        .tcp
        .take()
        .ok_or_else(|| io::Error::other("MASQUE server stack missing tcp accept"))?;

    let (mut h3_send, mut h3_recv) = stream.split();

    let conn_tx = connection.clone();
    let _egress = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        let mut batch = Vec::with_capacity(32);
        loop {
            batch.clear();
            let n = stack_output.recv_batch(&mut batch, 32).await;
            if n == 0 {
                break;
            }
            for pkt in batch.drain(..) {
                let dgram = encode_h3_datagram(qsid, &pkt);
                if conn_tx.max_datagram_size().is_some_and(|max| dgram.len() <= max) {
                    if conn_tx.send_datagram(dgram).is_err() {
                        return;
                    }
                } else {
                    let cap = encode_datagram_capsule(&pkt);
                    if h3_send.send_data(cap).await.is_err() {
                        return;
                    }
                }
            }
        }
    }));

    let conn_rx = connection.clone();
    let stack_input_dgram = stack_input.clone();
    let wake_dgram = handle.wake.clone();
    let _dgram_rx = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        while let Ok(frame) = conn_rx.read_datagram().await {
            if let Some(ip_slice) = decode_h3_datagram(&frame, qsid)
                && let Some(pkt) = rewrite_ip_packet_for_stack(ip_slice)
            {
                let _ = stack_input_dgram.try_send(pkt);
                wake_dgram.notify();
            }
        }
    }));

    let wake_cap = handle.wake.clone();
    let _cap_rx = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        let mut cap_buf = BytesMut::with_capacity(4096);
        let mut packets = Vec::new();
        while let Ok(Some(mut chunk)) = h3_recv.recv_data().await {
            while chunk.has_remaining() {
                let bytes = chunk.chunk();
                cap_buf.extend_from_slice(bytes);
                let len = bytes.len();
                chunk.advance(len);
            }
            packets.clear();
            parse_capsule_packets(&mut cap_buf, &mut packets);
            for raw in packets.drain(..) {
                if let Some(pkt) = rewrite_ip_packet_for_stack(&raw) {
                    let _ = stack_input.try_send(pkt);
                    wake_cap.notify();
                }
            }
        }
    }));

    while let Some(accepted) = tcp_rx.recv().await {
        let selector = selector.clone();
        let resolver = resolver.clone();
        crate::network_tasks::spawn(async move {
            let mut server_stream: Box<dyn AsyncStream> = Box::new(accepted.connection);
            let remote_location = NetLocation::from_ip_addr(accepted.target.ip(), accepted.target.port());
            let Ok(prepared) = PreparedTcp::new(&selector, remote_location, Vec::new()) else {
                return;
            };
            let prepared = prepared.with_source(Some(accepted.source));
            let Ok(route) = prepared.route(&mut server_stream, &selector, &resolver).await else {
                return;
            };
            let Ok(Ok(routed)) = timeout(Duration::from_secs(30), route.connect(&resolver)).await
            else {
                return;
            };
            let Some(TcpClientSetupResult {
                mut client_stream,
                early_data,
            }) = routed.setup
            else {
                return;
            };
            if let Some(data) = early_data {
                let _ = write_all(&mut server_stream, &data).await;
                let _ = tokio::io::AsyncWriteExt::flush(&mut server_stream).await;
            }
            if !routed.prefix.is_empty() {
                let _ = write_all(&mut client_stream, &routed.prefix).await;
                let _ = tokio::io::AsyncWriteExt::flush(&mut client_stream).await;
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
        });
    }
    Ok(())
}
