#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::collections::HashMap;
use std::io;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

use crate::address::ResolvedLocation;
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::prepend_stream::PrependStream;
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_LINES: usize = 64;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpUpgradeConfig<P> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub protocol: Box<P>,
}

impl<P> HttpUpgradeConfig<P> {
    pub fn validate(&self) -> io::Result<()> {
        if let Some(path) = &self.path {
            if !path.starts_with('/') || path.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "httpupgrade path must start with '/' and contain no whitespace",
                ));
            }
        }
        if let Some(host) = &self.host {
            if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "httpupgrade host contains invalid characters",
                ));
            }
        }
        Ok(())
    }
}

fn has_token(headers: &HashMap<String, String>, name: &str, token: &str) -> bool {
    headers.get(name).is_some_and(|value| {
        value
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case(token))
    })
}

async fn read_http_head(
    stream: &mut Box<dyn AsyncStream>,
) -> io::Result<(String, HashMap<String, String>, StreamReader)> {
    let mut reader = StreamReader::new_with_buffer_size(4096);
    let mut first_line: Option<String> = None;
    let mut headers = HashMap::new();
    let mut total_bytes = 0usize;
    let mut line_count = 0usize;

    loop {
        let line = reader.read_line(stream).await?;
        total_bytes += line.len() + 2;
        if total_bytes > MAX_HTTP_HEADER_BYTES || line_count >= MAX_HTTP_LINES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTPUpgrade headers exceed limit",
            ));
        }
        if line.is_empty() {
            break;
        }
        if first_line.is_none() {
            first_line = Some(line.to_owned());
        } else if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            headers
                .entry(key)
                .and_modify(|prev: &mut String| {
                    prev.push_str(", ");
                    prev.push_str(&val);
                })
                .or_insert(val);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTPUpgrade header line",
            ));
        }
        line_count += 1;
    }

    let first_line = first_line.ok_or_else(|| {
        io::Error::new(io::ErrorKind::UnexpectedEof, "empty HTTPUpgrade response")
    })?;
    Ok((first_line, headers, reader))
}

fn wrap_remainder(stream: Box<dyn AsyncStream>, reader: StreamReader) -> Box<dyn AsyncStream> {
    let data = reader.unparsed_data();
    if data.is_empty() {
        stream
    } else {
        Box::new(PrependStream::new(stream, Some(data.to_vec().into_boxed_slice())))
    }
}

#[derive(Debug)]
pub struct HttpUpgradeTcpClientHandler {
    authority: String,
    path: String,
    host: Option<String>,
    handler: Box<dyn TcpClientHandler>,
}

impl HttpUpgradeTcpClientHandler {
    pub fn new(
        authority: String,
        path: Option<String>,
        host: Option<String>,
        handler: Box<dyn TcpClientHandler>,
    ) -> Self {
        Self {
            authority,
            path: path.unwrap_or_else(|| "/".to_owned()),
            host,
            handler,
        }
    }

    async fn upgrade(&self, mut stream: Box<dyn AsyncStream>) -> io::Result<Box<dyn AsyncStream>> {
        let host = self
            .host
            .as_deref()
            .filter(|h| !h.is_empty())
            .unwrap_or(&self.authority);
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            self.path, host
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let (first_line, headers, reader) = read_http_head(&mut stream).await?;
        let mut status = first_line.split_whitespace();
        if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) || status.next() != Some("101") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTPUpgrade rejected: {first_line}"),
            ));
        }
        if !has_token(&headers, "upgrade", "websocket")
            || !has_token(&headers, "connection", "upgrade")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTPUpgrade response missing Upgrade/Connection headers",
            ));
        }
        Ok(wrap_remainder(stream, reader))
    }
}

#[async_trait]
impl TcpClientHandler for HttpUpgradeTcpClientHandler {
    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let upgraded = self.upgrade(client_stream).await?;
        self.handler
            .setup_client_tcp_stream(upgraded, remote_location)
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
        let upgraded = self.upgrade(client_stream).await?;
        self.handler
            .setup_client_udp_bidirectional(upgraded, target)
            .await
    }
}

#[cfg(feature = "test-servers")]
#[derive(Debug)]
pub struct HttpUpgradeTcpServerHandler {
    path: Option<String>,
    host: Option<String>,
    handler: Box<dyn TcpServerHandler>,
}

#[cfg(feature = "test-servers")]
impl HttpUpgradeTcpServerHandler {
    pub fn new(
        path: Option<String>,
        host: Option<String>,
        handler: Box<dyn TcpServerHandler>,
    ) -> Self {
        Self {
            path,
            host,
            handler,
        }
    }
}

#[cfg(feature = "test-servers")]
#[async_trait]
impl TcpServerHandler for HttpUpgradeTcpServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let (first_line, headers, reader) = read_http_head(&mut server_stream).await?;
        let mut parts = first_line.split_whitespace();
        let method = parts.next();
        let req_path = parts.next().unwrap_or("");
        if method != Some("GET")
            || !has_token(&headers, "upgrade", "websocket")
            || !has_token(&headers, "connection", "upgrade")
        {
            let _ = server_stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            let _ = server_stream.flush().await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTPUpgrade request",
            ));
        }
        if let Some(expected_path) = &self.path {
            if req_path != expected_path {
                let _ = server_stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = server_stream.flush().await;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTPUpgrade path mismatch",
                ));
            }
        }
        if let Some(expected_host) = &self.host {
            let actual_host = headers.get("host").map(String::as_str).unwrap_or("");
            if !actual_host.eq_ignore_ascii_case(expected_host) {
                let _ = server_stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = server_stream.flush().await;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTPUpgrade host mismatch",
                ));
            }
        }
        server_stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await?;
        server_stream.flush().await?;
        let upgraded = wrap_remainder(server_stream, reader);
        let mut result = self.handler.setup_server_stream(upgraded).await?;
        result.set_need_initial_flush(true);
        Ok(result)
    }
}
