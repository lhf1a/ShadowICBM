#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{Method, Request, Response, StatusCode, header};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;

use crate::address::{NetLocation, ResolvedLocation};
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncStream, AsyncWriteMessage,
};
use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional_with_sizes;
use crate::http2::client::format_authority;
use crate::http2::stream::H2MultiStream;
use crate::http2::transport::TransportErrors;
use crate::resolver::{Resolver, resolve_addresses};
use crate::resources;
use crate::tcp::carrier_dialer::CarrierDialer;
use crate::tcp::ingress::PreparedTcp;
use crate::tcp::tcp_handler::{
    ClientTransport, TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};
use crate::util::write_all;

const SETUP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CACHED_SESSIONS: usize = 16;
const H2_STREAM_WINDOW: u32 = 131_072; // TrustTunnel PROTOCOL.md §3.1
const H2_CONNECTION_WINDOW: u32 = 2 * 1024 * 1024;
const UDP2_AUTHORITY: &str = "_udp2";
const CHECK_AUTHORITY: &str = "_check";
const ICMP_AUTHORITY: &str = "_icmp";
const MAX_UDP2_PACKET: usize = 65_536 + 64;
const DEFAULT_USER_AGENT: &str = "ShadowICBM/1.0";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustTunnelClientConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

impl std::fmt::Debug for TrustTunnelClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustTunnelClientConfig")
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .field("user_agent", &self.user_agent)
            .finish()
    }
}

impl TrustTunnelClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.username.is_none() && self.password.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TrustTunnel password requires username",
            ));
        }
        Ok(())
    }

    fn auth_header(&self) -> Option<String> {
        self.username.as_deref().map(|user| {
            let pass = self.password.as_deref().unwrap_or("");
            format!("Basic {}", BASE64.encode(format!("{user}:{pass}")))
        })
    }

    fn user_agent(&self) -> &str {
        self.user_agent
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_USER_AGENT)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustTunnelServerConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl std::fmt::Debug for TrustTunnelServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustTunnelServerConfig")
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

fn encode_ip_16(ip: IpAddr) -> [u8; 16] {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let mut out = [0u8; 16];
            out[12..16].copy_from_slice(&v4.octets());
            out
        }
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn decode_ip_16(bytes: &[u8; 16]) -> IpAddr {
    if bytes[..12] == [0u8; 12] && *bytes != Ipv6Addr::LOCALHOST.octets() {
        IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]))
    } else {
        IpAddr::V6(Ipv6Addr::from(*bytes))
    }
}

fn encode_udp2_outgoing(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    out: &mut BytesMut,
) {
    let body_len = 16 + 2 + 16 + 2 + 1 + payload.len();
    out.clear();
    out.reserve(4 + body_len);
    out.put_u32(body_len as u32);
    out.extend_from_slice(&encode_ip_16(src.ip()));
    out.put_u16(src.port());
    out.extend_from_slice(&encode_ip_16(dst.ip()));
    out.put_u16(dst.port());
    out.put_u8(0); // app_name_len = 0
    out.extend_from_slice(payload);
}

fn encode_udp2_incoming(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    out: &mut BytesMut,
) {
    let body_len = 16 + 2 + 16 + 2 + payload.len();
    out.clear();
    out.reserve(4 + body_len);
    out.put_u32(body_len as u32);
    out.extend_from_slice(&encode_ip_16(src.ip()));
    out.put_u16(src.port());
    out.extend_from_slice(&encode_ip_16(dst.ip()));
    out.put_u16(dst.port());
    out.extend_from_slice(payload);
}

struct BridgedStream<O: Send + Sync + 'static> {
    inner: DuplexStream,
    _pump_in: AbortOnDropHandle<()>,
    _pump_out: AbortOnDropHandle<()>,
    _owner: O,
}

impl<O: Send + Sync + Unpin + 'static> AsyncRead for BridgedStream<O> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<O: Send + Sync + Unpin + 'static> AsyncWrite for BridgedStream<O> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<O: Send + Sync + Unpin + 'static> AsyncPing for BridgedStream<O> {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl<O: Send + Sync + Unpin + 'static> AsyncStream for BridgedStream<O> {}

fn bridge_h3_stream<O: Send + Sync + Unpin + 'static>(
    req_stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    owner: O,
) -> Box<dyn AsyncStream> {
    let (mut h3_send, mut h3_recv) = req_stream.split();
    let (client_side, bridge_side) = tokio::io::duplex(64 * 1024);
    let (mut bridge_r, mut bridge_w) = tokio::io::split(bridge_side);

    let pump_out = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            match bridge_r.read(&mut buf).await {
                Ok(0) => {
                    let _ = h3_send.finish().await;
                    break;
                }
                Ok(n) => {
                    if h3_send.send_data(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }));

    let pump_in = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        loop {
            match h3_recv.recv_data().await {
                Ok(Some(mut chunk)) => {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        if bridge_w.write_all(bytes).await.is_err() {
                            return;
                        }
                        let len = bytes.len();
                        chunk.advance(len);
                    }
                }
                Ok(None) | Err(_) => {
                    let _ = bridge_w.shutdown().await;
                    break;
                }
            }
        }
    }));

    Box::new(BridgedStream {
        inner: client_side,
        _pump_in: pump_in,
        _pump_out: pump_out,
        _owner: owner,
    })
}

#[cfg(feature = "test-servers")]
fn bridge_h3_server_stream(
    req_stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Box<dyn AsyncStream> {
    let (mut h3_send, mut h3_recv) = req_stream.split();
    let (server_side, bridge_side) = tokio::io::duplex(64 * 1024);
    let (mut bridge_r, mut bridge_w) = tokio::io::split(bridge_side);

    let pump_out = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            match bridge_r.read(&mut buf).await {
                Ok(0) => {
                    let _ = h3_send.finish().await;
                    break;
                }
                Ok(n) => {
                    if h3_send.send_data(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }));

    let pump_in = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        loop {
            match h3_recv.recv_data().await {
                Ok(Some(mut chunk)) => {
                    while chunk.has_remaining() {
                        let bytes = chunk.chunk();
                        if bridge_w.write_all(bytes).await.is_err() {
                            return;
                        }
                        let len = bytes.len();
                        chunk.advance(len);
                    }
                }
                Ok(None) | Err(_) => {
                    let _ = bridge_w.shutdown().await;
                    break;
                }
            }
        }
    }));

    Box::new(BridgedStream {
        inner: server_side,
        _pump_in: pump_in,
        _pump_out: pump_out,
        _owner: (),
    })
}

struct Udp2Outbound {
    src: SocketAddr,
    dst: SocketAddr,
    payload: Vec<u8>,
}

pub(crate) struct Udp2Mux {
    next_port: AtomicU16,
    clients: Arc<Mutex<HashMap<u16, mpsc::Sender<Bytes>>>>,
    tx: mpsc::Sender<Udp2Outbound>,
    closed: Arc<AtomicBool>,
    _reader: AbortOnDropHandle<()>,
    _writer: AbortOnDropHandle<()>,
}

impl Udp2Mux {
    fn start(stream: Box<dyn AsyncStream>) -> Arc<Self> {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Udp2Outbound>(128);
        let clients: Arc<Mutex<HashMap<u16, mpsc::Sender<Bytes>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));

        let writer_closed = closed.clone();
        let writer = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
            let mut frame = BytesMut::with_capacity(2048);
            while let Some(msg) = rx.recv().await {
                encode_udp2_outgoing(msg.src, msg.dst, &msg.payload, &mut frame);
                if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
            }
            writer_closed.store(true, Ordering::SeqCst);
        }));

        let reader_clients = clients.clone();
        let reader_closed = closed.clone();
        let reader = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
            let mut len_buf = [0u8; 4];
            let mut body = Vec::new();
            loop {
                if rd.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let len = u32::from_be_bytes(len_buf) as usize;
                if !(36..=MAX_UDP2_PACKET).contains(&len) {
                    break;
                }
                body.resize(len, 0);
                if rd.read_exact(&mut body).await.is_err() {
                    break;
                }
                let dst_port = u16::from_be_bytes([body[34], body[35]]);
                let payload = Bytes::copy_from_slice(&body[36..]);
                let sender = reader_clients.lock().get(&dst_port).cloned();
                if let Some(sender) = sender {
                    let _ = sender.try_send(payload);
                }
            }
            reader_closed.store(true, Ordering::SeqCst);
            reader_clients.lock().clear();
        }));

        Arc::new(Self {
            next_port: AtomicU16::new(1),
            clients,
            tx,
            closed,
            _reader: reader,
            _writer: writer,
        })
    }

    fn is_alive(&self) -> bool {
        !self.closed.load(Ordering::SeqCst) && !self.tx.is_closed()
    }

    fn open_channel(self: &Arc<Self>, dst: SocketAddr) -> io::Result<TrustTunnelUdpStream> {
        if !self.is_alive() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "TrustTunnel _udp2 stream closed",
            ));
        }
        let mut guard = self.clients.lock();
        let mut assigned = None;
        for _ in 0..u16::MAX {
            let port = self.next_port.fetch_add(1, Ordering::Relaxed).max(1);
            if !guard.contains_key(&port) {
                assigned = Some(port);
                break;
            }
        }
        let local_port = assigned.ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrInUse, "TrustTunnel _udp2 ports exhausted")
        })?;
        let (rx_tx, rx) = mpsc::channel(64);
        guard.insert(local_port, rx_tx);
        drop(guard);

        let src_ip = match dst.ip().to_canonical() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        Ok(TrustTunnelUdpStream {
            mux: self.clone(),
            local_port,
            src: SocketAddr::new(src_ip, local_port),
            dst,
            rx,
            pending_write: None,
            closed: false,
        })
    }
}

type PendingSend = Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + Sync>>;

pub(crate) struct TrustTunnelUdpStream {
    mux: Arc<Udp2Mux>,
    local_port: u16,
    src: SocketAddr,
    dst: SocketAddr,
    rx: mpsc::Receiver<Bytes>,
    pending_write: Option<PendingSend>,
    closed: bool,
}

impl Drop for TrustTunnelUdpStream {
    fn drop(&mut self) {
        self.mux.clients.lock().remove(&self.local_port);
        self.rx.close();
    }
}

impl AsyncReadMessage for TrustTunnelUdpStream {
    fn read_message_eof_on_empty(&self) -> bool {
        false
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "TrustTunnel UDP stream closed",
            )));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(data)) => {
                if data.len() > buf.remaining() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "UDP read buffer too small",
                    )));
                }
                buf.put_slice(&data);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "TrustTunnel UDP stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWriteMessage for TrustTunnelUdpStream {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<()>> {
        if self.closed || !self.mux.is_alive() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Some(pending) = self.pending_write.as_mut() {
            let res = std::task::ready!(pending.as_mut().poll(cx));
            self.pending_write = None;
            if let Err(e) = res {
                return Poll::Ready(Err(e));
            }
        }
        let tx = self.mux.tx.clone();
        let msg = Udp2Outbound {
            src: self.src,
            dst: self.dst,
            payload: buf.to_vec(),
        };
        let mut fut: PendingSend = Box::pin(async move {
            tx.send(msg)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TrustTunnel _udp2 closed"))
        });
        match fut.as_mut().poll(cx) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                self.pending_write = Some(fut);
                Poll::Pending
            }
        }
    }
}

impl AsyncFlushMessage for TrustTunnelUdpStream {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(pending) = self.pending_write.as_mut() {
            let res = std::task::ready!(pending.as_mut().poll(cx));
            self.pending_write = None;
            return Poll::Ready(res);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncShutdownMessage for TrustTunnelUdpStream {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(pending) = self.pending_write.as_mut() {
            let res = std::task::ready!(pending.as_mut().poll(cx));
            self.pending_write = None;
            if let Err(e) = res {
                return Poll::Ready(Err(e));
            }
        }
        self.closed = true;
        self.mux.clients.lock().remove(&self.local_port);
        self.rx.close();
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for TrustTunnelUdpStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for TrustTunnelUdpStream {}

// -----------------------------------------------------------------------------
// HTTP/2 Client
// -----------------------------------------------------------------------------

struct H2DriverHandle {
    errors: TransportErrors,
    driver: tokio::task::AbortHandle,
    _drain: oneshot::Sender<()>,
    retired: Arc<AtomicBool>,
}

#[derive(Clone)]
struct TrustTunnelH2Session {
    send_request: h2::client::SendRequest<Bytes>,
    driver: Arc<H2DriverHandle>,
    udp2: Arc<tokio::sync::Mutex<Option<Arc<Udp2Mux>>>>,
}

struct OwnedH2Stream {
    inner: H2MultiStream,
    _driver: Arc<H2DriverHandle>,
}

impl AsyncRead for OwnedH2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for OwnedH2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncPing for OwnedH2Stream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for OwnedH2Stream {}

impl TrustTunnelH2Session {
    async fn new(stream: Box<dyn AsyncStream>) -> io::Result<Self> {
        let errors = TransportErrors::default();
        let (send_request, connection) = crate::http2::client_builder()
            .initial_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONNECTION_WINDOW)
            .enable_push(false)
            .max_frame_size(16 * 1024)
            .max_header_list_size(16 * 1024)
            .max_concurrent_streams(1024)
            .handshake(errors.wrap(stream))
            .await
            .map_err(|e| errors.map_with("TrustTunnel H2 handshake failed", e))?;
        errors.start_driver();

        let (drain_tx, drain_rx) = oneshot::channel();
        let retired = Arc::new(AtomicBool::new(false));
        let driver_retired = retired.clone();
        let abort_handle = crate::network_tasks::spawn(async move {
            let result = tokio::select! {
                res = connection => Some(res),
                _ = drain_rx => None,
            };
            driver_retired.store(true, Ordering::SeqCst);
            if let Some(Err(e)) = result {
                log::debug!("TrustTunnel H2 connection ended: {e}");
            }
        })
        .abort_handle();

        Ok(Self {
            send_request,
            driver: Arc::new(H2DriverHandle {
                errors,
                driver: abort_handle,
                _drain: drain_tx,
                retired,
            }),
            udp2: Arc::new(tokio::sync::Mutex::new(None)),
        })
    }

    fn is_ready(&self) -> bool {
        !self.driver.retired.load(Ordering::SeqCst)
            && !self.driver.driver.is_finished()
            && matches!(
                self.send_request
                    .clone()
                    .poll_ready(&mut Context::from_waker(std::task::Waker::noop())),
                Poll::Ready(Ok(()))
            )
    }

    fn same_generation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.driver, &other.driver)
    }

    async fn open_connect(
        &mut self,
        authority: &str,
        user_agent: &str,
        auth_header: Option<&str>,
    ) -> io::Result<(Box<dyn AsyncStream>, bool)> {
        std::future::poll_fn(|cx| self.send_request.poll_ready(cx))
            .await
            .map_err(|e| self.driver.errors.map(e))?;
        let mut builder = Request::builder()
            .method(Method::CONNECT)
            .uri(authority)
            .header(header::USER_AGENT, user_agent);
        if let Some(auth) = auth_header {
            builder = builder.header(header::PROXY_AUTHORIZATION, auth);
        }
        let req = builder.body(()).map_err(io::Error::other)?;
        let (response_fut, send) = self
            .send_request
            .send_request(req, false)
            .map_err(|e| self.driver.errors.map(e))?;
        let response = timeout(SETUP_TIMEOUT, response_fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel CONNECT timed out"))?
            .map_err(|e| self.driver.errors.map(e))?;
        let status = response.status();
        if !status.is_success() {
            let auth_failed = status == StatusCode::PROXY_AUTHENTICATION_REQUIRED;
            let kind = if auth_failed {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::ConnectionRefused
            };
            return Err(io::Error::new(
                kind,
                format!("TrustTunnel CONNECT {authority} rejected with HTTP {status}"),
            ));
        }
        let (_, recv) = response.into_parts();
        let stream = OwnedH2Stream {
            inner: H2MultiStream::new(send, recv),
            _driver: self.driver.clone(),
        };
        Ok((Box::new(stream), false))
    }

    async fn udp2_mux(
        &mut self,
        config: &TrustTunnelClientConfig,
    ) -> io::Result<Arc<Udp2Mux>> {
        let udp2 = self.udp2.clone();
        let mut guard = udp2.lock().await;
        if let Some(existing) = guard.as_ref()
            && existing.is_alive()
        {
            return Ok(existing.clone());
        }
        let ua = format!("{} {UDP2_AUTHORITY}", config.user_agent());
        let auth = config.auth_header();
        let (stream, _) = self
            .open_connect(UDP2_AUTHORITY, &ua, auth.as_deref())
            .await?;
        let mux = Udp2Mux::start(stream);
        *guard = Some(mux.clone());
        Ok(mux)
    }
}

struct CachedH2Session {
    session: TrustTunnelH2Session,
    route: Arc<dyn CarrierDialer>,
}

#[derive(Clone)]
pub struct TrustTunnelTcpClientHandler {
    config: TrustTunnelClientConfig,
    sessions: Arc<Mutex<Vec<CachedH2Session>>>,
}

impl std::fmt::Debug for TrustTunnelTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustTunnelTcpClientHandler")
            .field("config", &self.config)
            .finish()
    }
}

impl TrustTunnelTcpClientHandler {
    pub fn new(config: TrustTunnelClientConfig) -> io::Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            sessions: Arc::new(Mutex::new(Vec::new())),
        })
    }

    async fn session_for(
        &self,
        transport: ClientTransport<'_>,
    ) -> io::Result<TrustTunnelH2Session> {
        {
            let mut sessions = self.sessions.lock();
            if let Some(idx) = sessions
                .iter()
                .position(|c| c.route.route_key() == transport.route.route_key() && c.session.is_ready())
            {
                let cached = sessions.remove(idx);
                let session = cached.session.clone();
                sessions.push(cached);
                return Ok(session);
            }
        }

        let session = TrustTunnelH2Session::new(transport.open.await?).await?;
        let mut retired = Vec::new();
        {
            let mut sessions = self.sessions.lock();
            let mut idx = 0;
            while idx < sessions.len() {
                if !sessions[idx].session.is_ready()
                    || sessions[idx].route.route_key() == transport.route.route_key()
                {
                    retired.push(sessions.remove(idx));
                } else {
                    idx += 1;
                }
            }
            if sessions.len() == MAX_CACHED_SESSIONS {
                retired.push(sessions.remove(0));
            }
            sessions.push(CachedH2Session {
                session: session.clone(),
                route: transport.route,
            });
        }
        drop(retired);
        Ok(session)
    }

    fn evict(&self, session: &TrustTunnelH2Session) {
        let mut sessions = self.sessions.lock();
        if let Some(pos) = sessions
            .iter()
            .position(|c| c.session.same_generation(session))
        {
            sessions.remove(pos);
        }
    }
}

#[async_trait]
impl TcpClientHandler for TrustTunnelTcpClientHandler {
    fn has_session_pool(&self) -> bool {
        true
    }

    fn supports_udp_over_tcp(&self) -> bool {
        true
    }

    async fn connect_client_tcp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let mut session = self.session_for(transport).await?;
        let authority = format_authority(target.location());
        let auth = self.config.auth_header();
        match session
            .open_connect(&authority, self.config.user_agent(), auth.as_deref())
            .await
        {
            Ok((stream, _)) => Ok(TcpClientSetupResult {
                client_stream: stream,
                early_data: None,
            }),
            Err(e) => {
                self.evict(&session);
                Err(e)
            }
        }
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let mut session = TrustTunnelH2Session::new(client_stream).await?;
        let authority = format_authority(remote_location.location());
        let auth = self.config.auth_header();
        let (stream, _) = session
            .open_connect(&authority, self.config.user_agent(), auth.as_deref())
            .await?;
        Ok(TcpClientSetupResult {
            client_stream: stream,
            early_data: None,
        })
    }

    async fn connect_client_udp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let mut session = self.session_for(transport).await?;
        let dst = target.resolved_addr().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TrustTunnel UDP requires resolved IP address",
            )
        })?;
        match session.udp2_mux(&self.config).await {
            Ok(mux) => Ok(Box::new(mux.open_channel(dst)?)),
            Err(e) => {
                self.evict(&session);
                Err(e)
            }
        }
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let mut session = TrustTunnelH2Session::new(client_stream).await?;
        let dst = target.resolved_addr().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TrustTunnel UDP requires resolved IP address",
            )
        })?;
        let mux = session.udp2_mux(&self.config).await?;
        Ok(Box::new(mux.open_channel(dst)?))
    }
}

// -----------------------------------------------------------------------------
// HTTP/3 Client (QUIC)
// -----------------------------------------------------------------------------

pub(crate) struct TrustTunnelH3Session {
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    udp2: Arc<tokio::sync::Mutex<Option<Arc<Udp2Mux>>>>,
    _driver: AbortOnDropHandle<()>,
}

pub(crate) async fn open_h3_session(
    connection: &quinn::Connection,
) -> io::Result<TrustTunnelH3Session> {
    let (mut driver, sender) = h3::client::builder()
        .max_field_section_size(16 * 1024)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(io::Error::other)?;
    let hold = sender.clone();
    let driver_task = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        let _hold = hold;
        let _ = driver.wait_idle().await;
    }));
    Ok(TrustTunnelH3Session {
        sender,
        udp2: Arc::new(tokio::sync::Mutex::new(None)),
        _driver: driver_task,
    })
}

async fn send_h3_connect<O: Send + Sync + Unpin + 'static>(
    session: &TrustTunnelH3Session,
    owner: O,
    authority: &str,
    user_agent: &str,
    auth_header: Option<&str>,
) -> io::Result<Box<dyn AsyncStream>> {
    let mut sender = session.sender.clone();
    let mut builder = Request::builder()
        .method(Method::CONNECT)
        .uri(authority)
        .header(header::USER_AGENT, user_agent);
    if let Some(auth) = auth_header {
        builder = builder.header(header::PROXY_AUTHORIZATION, auth);
    }
    let req = builder.body(()).map_err(io::Error::other)?;
    let mut req_stream = timeout(SETUP_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H3 CONNECT timed out"))?
        .map_err(io::Error::other)?;
    let resp = timeout(SETUP_TIMEOUT, req_stream.recv_response())
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H3 response timed out")
        })?
        .map_err(io::Error::other)?;
    if !resp.status().is_success() {
        let kind = if resp.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::ConnectionRefused
        };
        return Err(io::Error::new(
            kind,
            format!("TrustTunnel H3 CONNECT {authority} rejected with HTTP {}", resp.status()),
        ));
    }
    Ok(bridge_h3_stream(req_stream, owner))
}

pub(crate) async fn connect_h3_tcp<O: Send + Sync + Unpin + 'static>(
    session: &TrustTunnelH3Session,
    owner: O,
    config: &TrustTunnelClientConfig,
    target: &ResolvedLocation,
) -> io::Result<TcpClientSetupResult> {
    let authority = format_authority(target.location());
    let auth = config.auth_header();
    let client_stream =
        send_h3_connect(session, owner, &authority, config.user_agent(), auth.as_deref()).await?;
    Ok(TcpClientSetupResult {
        client_stream,
        early_data: None,
    })
}

pub(crate) async fn connect_h3_udp<O: Send + Sync + Unpin + 'static>(
    session: &TrustTunnelH3Session,
    owner: O,
    resolver: &Arc<dyn Resolver>,
    config: &TrustTunnelClientConfig,
    target: &ResolvedLocation,
) -> io::Result<Box<dyn AsyncMessageStream>> {
    let dst = if let Some(addr) = target.resolved_addr() {
        addr
    } else {
        let addrs = resolve_addresses(resolver, target.location()).await?;
        *addrs.first().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved UDP target address")
        })?
    };

    let mut guard = session.udp2.lock().await;
    let mux = if let Some(existing) = guard.as_ref()
        && existing.is_alive()
    {
        existing.clone()
    } else {
        let ua = format!("{} {UDP2_AUTHORITY}", config.user_agent());
        let auth = config.auth_header();
        let stream =
            send_h3_connect(session, owner, UDP2_AUTHORITY, &ua, auth.as_deref()).await?;
        let m = Udp2Mux::start(stream);
        *guard = Some(m.clone());
        m
    };
    drop(guard);

    Ok(Box::new(mux.open_channel(dst)?))
}

// -----------------------------------------------------------------------------
// Test Servers (H2 & H3)
// -----------------------------------------------------------------------------

#[cfg(feature = "test-servers")]
fn expected_auth_token(username: Option<&str>, password: Option<&str>) -> Option<Arc<String>> {
    username.map(|u| {
        let p = password.unwrap_or("");
        Arc::new(BASE64.encode(format!("{u}:{p}")))
    })
}

#[cfg(feature = "test-servers")]
fn check_proxy_auth<B>(req: &Request<B>, expected: Option<&str>) -> Result<(), StatusCode> {
    let Some(token) = expected else {
        return Ok(());
    };
    let valid = req
        .headers()
        .get_all(header::PROXY_AUTHORIZATION)
        .iter()
        .next()
        .is_some_and(|val| {
            let bytes = val.as_bytes();
            bytes.len() >= 6
                && bytes[..6].eq_ignore_ascii_case(b"Basic ")
                && bool::from(bytes[6..].ct_eq(token.as_bytes()))
        });
    if valid {
        Ok(())
    } else {
        Err(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
    }
}

#[cfg(feature = "test-servers")]
async fn serve_udp2_stream(stream: Box<dyn AsyncStream>) {
    let (mut rd, wr) = tokio::io::split(stream);
    let wr = Arc::new(tokio::sync::Mutex::new(wr));
    let sockets: Arc<Mutex<HashMap<([u8; 16], u16), Arc<UdpSocket>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut recv_tasks = JoinSet::new();

    let mut len_buf = [0u8; 4];
    let mut body = Vec::new();
    loop {
        tokio::select! {
            res = rd.read_exact(&mut len_buf) => {
                if res.is_err() {
                    break;
                }
            }
            _ = recv_tasks.join_next(), if !recv_tasks.is_empty() => continue,
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if !(37..=MAX_UDP2_PACKET).contains(&len) {
            break;
        }
        body.resize(len, 0);
        if rd.read_exact(&mut body).await.is_err() {
            break;
        }
        let mut src_raw = [0u8; 16];
        src_raw.copy_from_slice(&body[0..16]);
        let src_port = u16::from_be_bytes([body[16], body[17]]);
        let mut dst_raw = [0u8; 16];
        dst_raw.copy_from_slice(&body[18..34]);
        let dst_port = u16::from_be_bytes([body[34], body[35]]);
        let app_len = body[36] as usize;
        if 37 + app_len > len {
            break;
        }
        let payload = &body[37 + app_len..];
        let dst_ip = decode_ip_16(&dst_raw);
        let dst_addr = SocketAddr::new(dst_ip, dst_port);

        let key = (src_raw, src_port);
        let existing = sockets.lock().get(&key).cloned();
        let sock = if let Some(s) = existing {
            s
        } else {
            let bind_ip = if dst_addr.is_ipv6() {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            };
            let Ok(bound) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await else {
                continue;
            };
            let sock = Arc::new(bound);
            sockets.lock().insert(key, sock.clone());

            let sock_rx = sock.clone();
            let wr_tx = wr.clone();
            let src_client = SocketAddr::new(decode_ip_16(&src_raw), src_port);
            recv_tasks.spawn(async move {
                let mut pkt = vec![0u8; 65536];
                let mut frame = BytesMut::with_capacity(2048);
                while let Ok((n, remote)) = sock_rx.recv_from(&mut pkt).await {
                    encode_udp2_incoming(remote, src_client, &pkt[..n], &mut frame);
                    let mut guard = wr_tx.lock().await;
                    if guard.write_all(&frame).await.is_err() || guard.flush().await.is_err() {
                        break;
                    }
                }
            });
            sock
        };
        let _ = sock.send_to(payload, dst_addr).await;
    }
    recv_tasks.abort_all();
    while recv_tasks.join_next().await.is_some() {}
}

#[cfg(feature = "test-servers")]
async fn forward_tcp_tunnel(
    mut server_stream: Box<dyn AsyncStream>,
    authority: &str,
    peer: Option<SocketAddr>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) {
    let Ok(remote_location) = NetLocation::from_str(authority, None) else {
        return;
    };
    let Ok(prepared) = PreparedTcp::new(&selector, remote_location, Vec::new()) else {
        return;
    };
    let prepared = prepared.with_source(peer);
    let Ok(route) = prepared.route(&mut server_stream, &selector, &resolver).await else {
        return;
    };
    let Ok(Ok(routed)) = timeout(Duration::from_secs(30), route.connect(&resolver)).await else {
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
        if write_all(&mut server_stream, &data).await.is_err()
            || server_stream.flush().await.is_err()
        {
            return;
        }
    }
    if !routed.prefix.is_empty() {
        if write_all(&mut client_stream, &routed.prefix).await.is_err()
            || client_stream.flush().await.is_err()
        {
            return;
        }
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
}

#[cfg(feature = "test-servers")]
#[derive(Debug)]
pub struct TrustTunnelH2ServerHandler {
    expected_token: Option<Arc<String>>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
}

#[cfg(feature = "test-servers")]
impl TrustTunnelH2ServerHandler {
    pub fn new(
        config: TrustTunnelServerConfig,
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Self {
            expected_token: expected_auth_token(
                config.username.as_deref(),
                config.password.as_deref(),
            ),
            selector,
            resolver,
        }
    }
}

#[cfg(feature = "test-servers")]
#[async_trait]
impl TcpServerHandler for TrustTunnelH2ServerHandler {
    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let peer = server_stream.peer_addr();
        let expected = self.expected_token.clone();
        let selector = self.selector.clone();
        let resolver = self.resolver.clone();
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            let mut connection = match crate::http2::server_builder()
                .initial_window_size(H2_STREAM_WINDOW)
                .initial_connection_window_size(H2_CONNECTION_WINDOW)
                .max_frame_size(16 * 1024)
                .max_header_list_size(16 * 1024)
                .max_concurrent_streams(1024)
                .handshake(server_stream)
                .await
            {
                Ok(c) => c,
                Err(_) => return,
            };
            let mut tasks = JoinSet::new();
            loop {
                let accepted = tokio::select! {
                    res = connection.accept() => res,
                    _ = tasks.join_next(), if !tasks.is_empty() => continue,
                };
                let Some(Ok((request, mut respond))) = accepted else {
                    break;
                };
                if request.method() != Method::CONNECT {
                    let _ = respond.send_response(
                        Response::builder().status(StatusCode::METHOD_NOT_ALLOWED).body(()).unwrap(),
                        true,
                    );
                    continue;
                }
                if let Err(status) = check_proxy_auth(&request, expected.as_deref().map(String::as_str)) {
                    let _ = respond.send_response(
                        Response::builder().status(status).body(()).unwrap(),
                        true,
                    );
                    continue;
                }
                let Some(authority) = request
                    .uri()
                    .authority()
                    .map(|a| a.as_str().to_owned())
                    .or_else(|| {
                        request
                            .headers()
                            .get(header::HOST)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned)
                    })
                else {
                    let _ = respond.send_response(
                        Response::builder().status(StatusCode::BAD_REQUEST).body(()).unwrap(),
                        true,
                    );
                    continue;
                };

                if authority == CHECK_AUTHORITY || authority == ICMP_AUTHORITY {
                    let _ = respond.send_response(
                        Response::builder().status(StatusCode::OK).body(()).unwrap(),
                        authority == CHECK_AUTHORITY,
                    );
                    continue;
                }

                let Ok(send) = respond.send_response(
                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                    false,
                ) else {
                    continue;
                };
                let recv = request.into_body();
                let stream: Box<dyn AsyncStream> = Box::new(H2MultiStream::new(send, recv));
                if authority == UDP2_AUTHORITY {
                    tasks.spawn(async move {
                        serve_udp2_stream(stream).await;
                    });
                } else {
                    let selector = selector.clone();
                    let resolver = resolver.clone();
                    tasks.spawn(async move {
                        forward_tcp_tunnel(stream, &authority, peer, selector, resolver).await;
                    });
                }
            }
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        })))
    }
}

#[cfg(feature = "test-servers")]
pub(crate) async fn start_trusttunnel_h3_server(
    bind_address: SocketAddr,
    quic_server_config: Arc<dyn quinn::crypto::ServerConfig>,
    config: TrustTunnelServerConfig,
    client_proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    num_endpoints: usize,
) -> io::Result<Vec<JoinHandle<()>>> {
    let mut server_config = quinn::ServerConfig::with_crypto(quic_server_config);
    let memory_bytes = resources::configure_quic(&mut server_config, 256, 32);
    let endpoints = crate::listener_tasks::QuicListener::bind_all(
        bind_address,
        server_config,
        num_endpoints,
        memory_bytes,
    )?;
    let expected = expected_auth_token(config.username.as_deref(), config.password.as_deref());
    let mut handles = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let expected = expected.clone();
        let selector = client_proxy_selector.clone();
        let resolver = resolver.clone();
        handles.push(crate::network_tasks::spawn(async move {
            let mut tasks = crate::listener_tasks::ListenerTasks::immediate();
            loop {
                let incoming = tokio::select! {
                    c = endpoint.accept() => c,
                    _ = tasks.join_next(), if !tasks.is_empty() => continue,
                };
                let Some(incoming) = incoming else { break };
                let Some(permit) = resources::try_connection(Some(incoming.remote_address().ip()))
                else {
                    incoming.refuse();
                    continue;
                };
                let Ok(conn_fut) = incoming.accept() else {
                    continue;
                };
                let expected = expected.clone();
                let selector = selector.clone();
                let resolver = resolver.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let Ok(conn) = conn_fut.await else {
                        return;
                    };
                    let peer = conn.remote_address();
                    let Ok(mut h3_conn) =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver_req)) = h3_conn.accept().await {
                        let expected = expected.clone();
                        let selector = selector.clone();
                        let resolver = resolver.clone();
                        crate::network_tasks::spawn(async move {
                            let Ok((req, mut stream)) = resolver_req.resolve_request().await else {
                                return;
                            };
                            if req.method() != Method::CONNECT {
                                let _ = stream
                                    .send_response(
                                        Response::builder()
                                            .status(StatusCode::METHOD_NOT_ALLOWED)
                                            .body(())
                                            .unwrap(),
                                    )
                                    .await;
                                let _ = stream.finish().await;
                                return;
                            }
                            if let Err(status) =
                                check_proxy_auth(&req, expected.as_deref().map(String::as_str))
                            {
                                let _ = stream
                                    .send_response(
                                        Response::builder().status(status).body(()).unwrap(),
                                    )
                                    .await;
                                let _ = stream.finish().await;
                                return;
                            }
                            let Some(authority) = req
                                .uri()
                                .authority()
                                .map(|a| a.as_str().to_owned())
                            else {
                                let _ = stream
                                    .send_response(
                                        Response::builder()
                                            .status(StatusCode::BAD_REQUEST)
                                            .body(())
                                            .unwrap(),
                                    )
                                    .await;
                                let _ = stream.finish().await;
                                return;
                            };
                            if authority == CHECK_AUTHORITY || authority == ICMP_AUTHORITY {
                                let _ = stream
                                    .send_response(
                                        Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                    )
                                    .await;
                                let _ = stream.finish().await;
                                return;
                            }
                            if stream
                                .send_response(
                                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                )
                                .await
                                .is_err()
                            {
                                return;
                            }
                            let bridged = bridge_h3_server_stream(stream);
                            if authority == UDP2_AUTHORITY {
                                serve_udp2_stream(bridged).await;
                            } else {
                                forward_tcp_tunnel(bridged, &authority, Some(peer), selector, resolver)
                                    .await;
                            }
                        });
                    }
                });
            }
        }));
    }
    Ok(handles)
}

#[cfg(all(test, feature = "test-servers"))]
mod tests {
    use super::*;

    struct TestDuplex(tokio::io::DuplexStream);
    impl AsyncRead for TestDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for TestDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }
    impl AsyncPing for TestDuplex {
        fn supports_ping(&self) -> bool {
            false
        }
        fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
            Poll::Ready(Ok(false))
        }
    }
    impl AsyncStream for TestDuplex {}

    #[tokio::test]
    async fn trusttunnel_h2_tcp_udp2_and_auth_rejection() {
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let selector = Arc::new(
            crate::tcp::tcp_client_handler_factory::create_test_selector(
                vec![crate::config::ResolvedRuleConfig::default()],
                resolver.clone(),
            )
            .unwrap(),
        );
        let server = TrustTunnelH2ServerHandler::new(
            TrustTunnelServerConfig {
                username: Some("ttuser".to_owned()),
                password: Some("ttpass".to_owned()),
            },
            selector,
            resolver,
        );

        let (c_stream, s_stream) = tokio::io::duplex(64 * 1024);
        let TcpServerSetupResult::Session(srv_fut) = server
            .setup_server_stream(Box::new(TestDuplex(s_stream)))
            .await
            .unwrap()
        else {
            panic!("expected Session");
        };
        let srv_task = tokio::spawn(srv_fut);

        let client = TrustTunnelTcpClientHandler::new(TrustTunnelClientConfig {
            username: Some("ttuser".to_owned()),
            password: Some("ttpass".to_owned()),
            user_agent: None,
        })
        .unwrap();

        let mut session = TrustTunnelH2Session::new(Box::new(TestDuplex(c_stream)))
            .await
            .unwrap();

        // TCP CONNECT over shared H2 session
        let (mut tcp_stream, _) = session
            .open_connect(
                &tcp_addr.to_string(),
                DEFAULT_USER_AGENT,
                client.config.auth_header().as_deref(),
            )
            .await
            .unwrap();
        tcp_stream.write_all(b"tt-tcp-ok").await.unwrap();
        tcp_stream.flush().await.unwrap();
        let mut out = [0u8; 9];
        tcp_stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"tt-tcp-ok");

        // UDP _udp2 over same H2 session
        let mux = session.udp2_mux(&client.config).await.unwrap();
        let mut udp_stream = mux.open_channel(udp_addr).unwrap();
        futures::future::poll_fn(|cx| Pin::new(&mut udp_stream).poll_write_message(cx, b"tt-udp-ok"))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let mut rbuf = ReadBuf::new(&mut buf);
        futures::future::poll_fn(|cx| Pin::new(&mut udp_stream).poll_read_message(cx, &mut rbuf))
            .await
            .unwrap();
        assert_eq!(rbuf.filled(), b"tt-udp-ok");

        // Wrong password returns PermissionDenied (407)
        let err = session
            .open_connect(&tcp_addr.to_string(), DEFAULT_USER_AGENT, Some("Basic d3Jvbmc="))
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        srv_task.abort();
    }
}
