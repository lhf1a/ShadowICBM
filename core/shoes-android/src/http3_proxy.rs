#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use bytes::{Buf, Bytes};
use http::{Method, Request, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncPing, AsyncStream};
use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional_with_sizes;
use crate::resolver::Resolver;
use crate::tcp::ingress::PreparedTcp;
use crate::tcp::tcp_handler::TcpClientSetupResult;
use crate::util::write_all;

const SETUP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Http3ClientConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub padding: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl Http3ClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.username.is_none() && self.password.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP/3 proxy password requires username",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Http3ServerConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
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

pub(crate) async fn open_session(
    connection: &quinn::Connection,
) -> io::Result<(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, AbortOnDropHandle<()>)> {
    let (mut driver, sender) = h3::client::builder()
        .max_field_section_size(16 * 1024)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(io::Error::other)?;
    let hold = sender.clone();
    let task = AbortOnDropHandle::new(crate::network_tasks::spawn(async move {
        let _hold = hold;
        let _ = driver.wait_idle().await;
    }));
    Ok((sender, task))
}

fn format_authority(location: &NetLocation) -> String {
    match location.address() {
        Address::Ipv6(ip) => format!("[{ip}]:{}", location.port()),
        other => format!("{other}:{}", location.port()),
    }
}

pub(crate) async fn connect_tcp<O: Send + Sync + Unpin + 'static>(
    mut sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    owner: O,
    config: &Http3ClientConfig,
    target: &ResolvedLocation,
) -> io::Result<TcpClientSetupResult> {
    let authority = format_authority(target.location());
    let mut builder = Request::builder().method(Method::CONNECT).uri(authority);
    if let Some(user) = &config.username {
        let pass = config.password.as_deref().unwrap_or("");
        let token = BASE64.encode(format!("{user}:{pass}"));
        builder = builder.header(header::PROXY_AUTHORIZATION, format!("Basic {token}"));
    }
    if config.padding {
        builder = builder.header("padding", "1234567890abcdef");
    }
    let req = builder.body(()).map_err(io::Error::other)?;
    let mut req_stream = timeout(SETUP_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP/3 CONNECT timed out"))?
        .map_err(io::Error::other)?;
    let resp = timeout(SETUP_TIMEOUT, req_stream.recv_response())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP/3 CONNECT response timed out"))?
        .map_err(io::Error::other)?;
    if !resp.status().is_success() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("HTTP/3 proxy returned HTTP {}", resp.status()),
        ));
    }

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

    Ok(TcpClientSetupResult {
        client_stream: Box::new(BridgedStream {
            inner: client_side,
            _pump_in: pump_in,
            _pump_out: pump_out,
            _owner: owner,
        }),
        early_data: None,
    })
}

#[cfg(feature = "test-servers")]
pub(crate) async fn start_http3_server(
    bind_address: SocketAddr,
    quic_server_config: Arc<dyn quinn::crypto::ServerConfig>,
    username: Option<String>,
    password: Option<String>,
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

    let expected_auth: Option<Arc<String>> = username.map(|u| {
        let p = password.unwrap_or_default();
        Arc::new(format!("Basic {}", BASE64.encode(format!("{u}:{p}"))))
    });

    let mut handles = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        let expected_auth = expected_auth.clone();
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
                let expected_auth = expected_auth.clone();
                let selector = selector.clone();
                let resolver = resolver.clone();
                tasks.spawn(async move {
                    if let Ok(connecting) = incoming.accept()
                        && let Ok(conn) = connecting.await
                    {
                        let _ = serve_connection(conn, expected_auth, selector, resolver).await;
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
    expected_auth: Option<Arc<String>>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    let peer_addr = connection.remote_address();
    let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
        h3::server::Connection::new(h3_quinn::Connection::new(connection))
            .await
            .map_err(io::Error::other)?;
    loop {
        let Ok(Some(resolver_req)) = h3_conn.accept().await else {
            break;
        };
        let expected_auth = expected_auth.clone();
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
            if let Some(expected) = &expected_auth {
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
                    return;
                }
            }
            let Some(authority) = req.uri().authority() else {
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
            let Ok(remote_location) = NetLocation::from_str(authority.as_str(), None) else {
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
            if stream
                .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                .await
                .is_err()
            {
                return;
            }

            let (mut h3_send, mut h3_recv) = stream.split();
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
            let mut server_stream: Box<dyn AsyncStream> = Box::new(BridgedStream {
                inner: server_side,
                _pump_in: pump_in,
                _pump_out: pump_out,
                _owner: (),
            });
            let Ok(prepared) = PreparedTcp::new(&selector, remote_location, Vec::new()) else {
                return;
            };
            let prepared = prepared.with_source(Some(peer_addr));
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
        });
    }
    Ok(())
}
