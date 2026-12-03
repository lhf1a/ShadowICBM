#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{Request, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::address::ResolvedLocation;
use crate::async_stream::{AsyncMessageStream, AsyncPing, AsyncStream};
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};

const MAX_GRPC_FRAME_LEN: usize = 4 * 1024 * 1024;
const MAX_GRPC_WRITE_CHUNK: usize = 32 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcConfig<P> {
    pub service_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    pub protocol: Box<P>,
}

impl<P> GrpcConfig<P> {
    pub fn validate(&self) -> io::Result<()> {
        let sn = self.service_name.trim();
        if sn.is_empty() || sn.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gRPC service_name must be non-empty and contain no whitespace",
            ));
        }
        if let Some(auth) = &self.authority {
            if auth.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "gRPC authority contains invalid characters",
                ));
            }
        }
        if let Some(mode) = &self.mode {
            if !matches!(mode.as_str(), "" | "gun" | "multi") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "gRPC mode must be 'gun' or 'multi'",
                ));
            }
        }
        Ok(())
    }

    pub fn request_path(&self) -> String {
        let sn = self.service_name.trim().trim_matches('/');
        let suffix = if self.mode.as_deref() == Some("multi") {
            "TunMulti"
        } else {
            "Tun"
        };
        format!("/{sn}/{suffix}")
    }
}

fn encode_varint(mut v: usize, out: &mut BytesMut) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.put_u8(b);
        if v == 0 {
            break;
        }
    }
}

fn decode_varint(input: &[u8]) -> io::Result<(usize, usize)> {
    let mut value: usize = 0;
    let mut shift = 0u32;
    for (i, &b) in input.iter().enumerate() {
        if shift >= usize::BITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gRPC protobuf varint overflow",
            ));
        }
        value |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Ok((value, i + 1));
        }
        shift += 7;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "truncated gRPC protobuf varint",
    ))
}

fn encode_grpc_hunk(payload: &[u8]) -> Bytes {
    let mut varint = BytesMut::with_capacity(10);
    encode_varint(payload.len(), &mut varint);
    let proto_len = 1 + varint.len() + payload.len();
    let mut frame = BytesMut::with_capacity(5 + proto_len);
    frame.put_u8(0);
    frame.put_u32(proto_len as u32);
    frame.put_u8(0x0a);
    frame.extend_from_slice(&varint);
    frame.extend_from_slice(payload);
    frame.freeze()
}

fn decode_grpc_hunk(mut body: &[u8], out: &mut BytesMut) -> io::Result<()> {
    while !body.is_empty() {
        let (tag, consumed) = decode_varint(body)?;
        body = &body[consumed..];
        let wire_type = tag & 0x07;
        let field_num = tag >> 3;
        match wire_type {
            2 => {
                let (len, n) = decode_varint(body)?;
                body = &body[n..];
                if len > body.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated gRPC protobuf field",
                    ));
                }
                if field_num == 1 {
                    out.extend_from_slice(&body[..len]);
                }
                body = &body[len..];
            }
            0 => {
                let (_, n) = decode_varint(body)?;
                body = &body[n..];
            }
            1 => {
                if body.len() < 8 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated gRPC fixed64 field",
                    ));
                }
                body = &body[8..];
            }
            5 => {
                if body.len() < 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated gRPC fixed32 field",
                    ));
                }
                body = &body[4..];
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported gRPC protobuf wire type",
                ));
            }
        }
    }
    Ok(())
}

enum RecvState {
    Pending(h2::client::ResponseFuture),
    Ready(h2::RecvStream),
    Done,
}

pub struct GrpcStream {
    send: h2::SendStream<Bytes>,
    recv: RecvState,
    raw_in: BytesMut,
    decoded_in: BytesMut,
    pending_out: Bytes,
    pending_payload_len: usize,
    shutdown_sent: bool,
    is_server: bool,
    _driver: tokio::task::JoinHandle<()>,
}

impl GrpcStream {
    fn new_client(
        send: h2::SendStream<Bytes>,
        resp_fut: h2::client::ResponseFuture,
        driver: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self {
            send,
            recv: RecvState::Pending(resp_fut),
            raw_in: BytesMut::with_capacity(8192),
            decoded_in: BytesMut::with_capacity(8192),
            pending_out: Bytes::new(),
            pending_payload_len: 0,
            shutdown_sent: false,
            is_server: false,
            _driver: driver,
        }
    }

    fn new_server(
        send: h2::SendStream<Bytes>,
        recv: h2::RecvStream,
        driver: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self {
            send,
            recv: RecvState::Ready(recv),
            raw_in: BytesMut::with_capacity(8192),
            decoded_in: BytesMut::with_capacity(8192),
            pending_out: Bytes::new(),
            pending_payload_len: 0,
            shutdown_sent: false,
            is_server: true,
            _driver: driver,
        }
    }

    fn drain_frames(&mut self) -> io::Result<()> {
        while self.raw_in.len() >= 5 {
            let compressed = self.raw_in[0];
            if compressed != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "compressed gRPC frames are not supported",
                ));
            }
            let frame_len = u32::from_be_bytes([
                self.raw_in[1],
                self.raw_in[2],
                self.raw_in[3],
                self.raw_in[4],
            ]) as usize;
            if frame_len > MAX_GRPC_FRAME_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "gRPC frame exceeds maximum length",
                ));
            }
            if self.raw_in.len() < 5 + frame_len {
                break;
            }
            self.raw_in.advance(5);
            let body = self.raw_in.split_to(frame_len);
            decode_grpc_hunk(&body, &mut self.decoded_in)?;
        }
        Ok(())
    }

    fn flush_pending_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_out.is_empty() {
            self.send.reserve_capacity(self.pending_out.len());
            match self.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Ready(Some(Ok(cap))) => {
                    let n = cap.min(self.pending_out.len());
                    let chunk = self.pending_out.split_to(n);
                    self.send.send_data(chunk, false).map_err(io::Error::other)?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        self._driver.abort();
    }
}

impl AsyncPing for GrpcStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.decoded_in.is_empty() {
                let n = self.decoded_in.len().min(buf.remaining());
                buf.put_slice(&self.decoded_in.split_to(n));
                return Poll::Ready(Ok(()));
            }
            match &mut self.recv {
                RecvState::Pending(fut) => match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(resp)) => {
                        if resp.status() != StatusCode::OK {
                            self.recv = RecvState::Done;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("gRPC HTTP status {}", resp.status()),
                            )));
                        }
                        self.recv = RecvState::Ready(resp.into_body());
                    }
                    Poll::Ready(Err(e)) => {
                        self.recv = RecvState::Done;
                        return Poll::Ready(Err(io::Error::other(e)));
                    }
                },
                RecvState::Ready(recv) => match recv.poll_data(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Ok(data))) => {
                        let len = data.len();
                        if len > 0 {
                            let _ = recv.flow_control().release_capacity(len);
                            self.raw_in.extend_from_slice(&data);
                            self.drain_frames()?;
                        }
                    }
                    Poll::Ready(Some(Err(e))) => {
                        self.recv = RecvState::Done;
                        return Poll::Ready(Err(io::Error::other(e)));
                    }
                    Poll::Ready(None) => {
                        self.recv = RecvState::Done;
                        if !self.raw_in.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated gRPC frame at EOF",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                },
                RecvState::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC stream already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.pending_payload_len > 0 {
            match self.flush_pending_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.pending_out.clear();
                    self.pending_payload_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    let written = self.pending_payload_len;
                    self.pending_payload_len = 0;
                    return Poll::Ready(Ok(written));
                }
            }
        }
        let take = buf.len().min(MAX_GRPC_WRITE_CHUNK);
        self.pending_out = encode_grpc_hunk(&buf[..take]);
        self.pending_payload_len = take;
        match self.flush_pending_out(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                self.pending_out.clear();
                self.pending_payload_len = 0;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(())) => {
                self.pending_payload_len = 0;
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_pending_out(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Pending = self.flush_pending_out(cx)? {
            return Poll::Pending;
        }
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            if self.is_server {
                let mut trailers = header::HeaderMap::new();
                trailers.insert(
                    header::HeaderName::from_static("grpc-status"),
                    header::HeaderValue::from_static("0"),
                );
                let _ = self.send.send_trailers(trailers);
            } else {
                let _ = self.send.send_data(Bytes::new(), true);
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for GrpcStream {}

#[derive(Debug)]
pub struct GrpcTcpClientHandler {
    authority: String,
    path: String,
    handler: Box<dyn TcpClientHandler>,
}

impl GrpcTcpClientHandler {
    pub fn new(authority: String, path: String, handler: Box<dyn TcpClientHandler>) -> Self {
        Self {
            authority,
            path,
            handler,
        }
    }

    async fn open_stream(&self, client_stream: Box<dyn AsyncStream>) -> io::Result<Box<dyn AsyncStream>> {
        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(1 << 20)
            .initial_connection_window_size(2 << 20);
        let (mut send_req, conn) = builder
            .handshake(client_stream)
            .await
            .map_err(io::Error::other)?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });

        let uri = format!("https://{}{}", self.authority, self.path);
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/grpc")
            .header(header::TE, "trailers")
            .header(header::USER_AGENT, "grpc-go/1.64.0")
            .body(())
            .map_err(io::Error::other)?;

        let (resp_fut, send_stream) = send_req
            .send_request(req, false)
            .map_err(io::Error::other)?;
        Ok(Box::new(GrpcStream::new_client(send_stream, resp_fut, driver)))
    }
}

#[async_trait]
impl TcpClientHandler for GrpcTcpClientHandler {
    fn validate_alpn(&self, alpn: Option<&[u8]>) -> io::Result<()> {
        if let Some(proto) = alpn {
            if proto != b"h2" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "gRPC requires HTTP/2 (ALPN h2)",
                ));
            }
        }
        Ok(())
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let stream = self.open_stream(client_stream).await?;
        self.handler
            .setup_client_tcp_stream(stream, remote_location)
            .await
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.handler.supports_udp_over_tcp()
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let stream = self.open_stream(client_stream).await?;
        self.handler
            .setup_client_udp_bidirectional(stream, target)
            .await
    }
}

#[cfg(feature = "test-servers")]
#[derive(Debug)]
pub struct GrpcTcpServerHandler {
    service_name: String,
    handler: Box<dyn TcpServerHandler>,
}

#[cfg(feature = "test-servers")]
impl GrpcTcpServerHandler {
    pub fn new(service_name: String, handler: Box<dyn TcpServerHandler>) -> Self {
        Self {
            service_name,
            handler,
        }
    }
}

#[cfg(feature = "test-servers")]
#[async_trait]
impl TcpServerHandler for GrpcTcpServerHandler {
    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let mut builder = h2::server::Builder::new();
        builder
            .initial_window_size(1 << 20)
            .initial_connection_window_size(2 << 20);
        let mut conn = builder
            .handshake(server_stream)
            .await
            .map_err(io::Error::other)?;
        let Some(next) = conn.accept().await else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "gRPC client closed connection before request",
            ));
        };
        let (req, mut respond) = next.map_err(io::Error::other)?;
        let expected_gun = format!("/{}/Tun", self.service_name.trim_matches('/'));
        let expected_multi = format!("/{}/TunMulti", self.service_name.trim_matches('/'));
        let path = req.uri().path();
        if req.method() != http::Method::POST
            || (path != expected_gun && path != expected_multi)
        {
            let _ = respond.send_response(
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(())
                    .unwrap(),
                true,
            );
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected gRPC path: {path}"),
            ));
        }
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(())
            .map_err(io::Error::other)?;
        let send_stream = respond.send_response(resp, false).map_err(io::Error::other)?;
        let recv_stream = req.into_body();
        let driver = tokio::spawn(async move {
            while let Some(res) = conn.accept().await {
                if res.is_err() {
                    break;
                }
            }
        });
        let grpc_stream: Box<dyn AsyncStream> =
            Box::new(GrpcStream::new_server(send_stream, recv_stream, driver));
        let mut result = self.handler.setup_server_stream(grpc_stream).await?;
        result.set_need_initial_flush(true);
        Ok(result)
    }
}
