#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use bytes::{Buf, BufMut, BytesMut};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncPing, AsyncStream};
use crate::client_proxy_selector::ClientProxySelector;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MAX_CHUNK_LEN: usize = 2048;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

fn default_hkdf_info() -> String {
    "brook".to_owned()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrookConfig {
    pub password: String,
    #[serde(default = "default_hkdf_info")]
    pub client_hkdf_info: String,
    #[serde(default = "default_hkdf_info")]
    pub server_hkdf_info: String,
}

impl BrookConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Brook password must not be empty",
            ));
        }
        Ok(())
    }
}

struct Aes256KeyLen;
impl KeyType for Aes256KeyLen {
    fn len(&self) -> usize {
        32
    }
}

fn derive_brook_key(password: &[u8], nonce: &[u8; NONCE_LEN], info: &[u8]) -> io::Result<LessSafeKey> {
    let salt = Salt::new(HKDF_SHA256, nonce);
    let prk = salt.extract(password);
    let infos = [info];
    let okm = prk
        .expand(&infos, Aes256KeyLen)
        .map_err(|_| io::Error::other("Brook HKDF expand failed"))?;
    let mut key_bytes = [0u8; 32];
    okm.fill(&mut key_bytes)
        .map_err(|_| io::Error::other("Brook HKDF fill failed"))?;
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| io::Error::other("Brook AES-256-GCM key init failed"))?;
    Ok(LessSafeKey::new(unbound))
}

fn inc_brook_nonce(nonce: &mut [u8; NONCE_LEN]) {
    let v = u64::from_le_bytes(nonce[0..8].try_into().unwrap()).wrapping_add(1);
    nonce[0..8].copy_from_slice(&v.to_le_bytes());
}

fn seal_chunk(key: &LessSafeKey, nonce: &mut [u8; NONCE_LEN], plaintext: &[u8], out: &mut BytesMut) -> io::Result<()> {
    let mut len_buf = [(plaintext.len() >> 8) as u8, (plaintext.len() & 0xff) as u8];
    let len_tag = key
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(*nonce), Aad::empty(), &mut len_buf)
        .map_err(|_| io::Error::other("Brook encrypt length failed"))?;
    inc_brook_nonce(nonce);

    let mut body = plaintext.to_vec();
    let body_tag = key
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(*nonce), Aad::empty(), &mut body)
        .map_err(|_| io::Error::other("Brook encrypt payload failed"))?;
    inc_brook_nonce(nonce);

    out.reserve(2 + TAG_LEN + body.len() + TAG_LEN);
    out.extend_from_slice(&len_buf);
    out.extend_from_slice(len_tag.as_ref());
    out.extend_from_slice(&body);
    out.extend_from_slice(body_tag.as_ref());
    Ok(())
}

fn open_chunk_len(key: &LessSafeKey, nonce: &mut [u8; NONCE_LEN], raw: &[u8]) -> io::Result<usize> {
    let mut buf = raw.to_vec();
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), &mut buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Brook length tag verification failed"))?;
    inc_brook_nonce(nonce);
    if plain.len() != 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid Brook chunk length"));
    }
    Ok(u16::from_be_bytes([plain[0], plain[1]]) as usize)
}

fn open_chunk_body(key: &LessSafeKey, nonce: &mut [u8; NONCE_LEN], raw: &[u8]) -> io::Result<Vec<u8>> {
    let mut buf = raw.to_vec();
    let plain = key
        .open_in_place(Nonce::assume_unique_for_key(*nonce), Aad::empty(), &mut buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Brook payload tag verification failed"))?;
    inc_brook_nonce(nonce);
    Ok(plain.to_vec())
}

fn encode_brook_addr(location: &NetLocation, out: &mut BytesMut) -> io::Result<()> {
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
                io::Error::new(io::ErrorKind::InvalidInput, "Brook hostname exceeds 255 bytes")
            })?;
            if len == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty Brook hostname"));
            }
            out.put_u8(ATYP_DOMAIN);
            out.put_u8(len);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.put_u16(location.port());
    Ok(())
}

fn decode_brook_first_payload(data: &[u8]) -> io::Result<(NetLocation, Vec<u8>)> {
    if data.len() < 4 + 1 + 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Brook header too short"));
    }
    let _timestamp = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let atyp = data[4];
    let mut idx = 5;
    let addr = match atyp {
        ATYP_IPV4 => {
            if data.len() < idx + 4 + 2 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short Brook IPv4 header"));
            }
            let ip = Ipv4Addr::new(data[idx], data[idx + 1], data[idx + 2], data[idx + 3]);
            idx += 4;
            Address::Ipv4(ip)
        }
        ATYP_IPV6 => {
            if data.len() < idx + 16 + 2 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short Brook IPv6 header"));
            }
            let octets: [u8; 16] = data[idx..idx + 16].try_into().unwrap();
            idx += 16;
            Address::Ipv6(Ipv6Addr::from(octets))
        }
        ATYP_DOMAIN => {
            if data.len() < idx + 1 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short Brook domain len"));
            }
            let dlen = data[idx] as usize;
            idx += 1;
            if dlen == 0 || data.len() < idx + dlen + 2 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short Brook domain"));
            }
            let host = std::str::from_utf8(&data[idx..idx + dlen])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Brook UTF-8 host"))?;
            idx += dlen;
            Address::from(host)?
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid Brook atyp 0x{other:02x}"),
            ));
        }
    };
    let port = u16::from_be_bytes([data[idx], data[idx + 1]]);
    idx += 2;
    Ok((NetLocation::new(addr, port), data[idx..].to_vec()))
}

enum ReadState {
    NeedNonce { password: Vec<u8>, info: Vec<u8> },
    NeedLen { key: LessSafeKey, nonce: [u8; NONCE_LEN] },
    NeedBody { key: LessSafeKey, nonce: [u8; NONCE_LEN], len: usize },
}

struct BrookStream {
    inner: Box<dyn AsyncStream>,
    write_key: LessSafeKey,
    write_nonce: [u8; NONCE_LEN],
    write_buf: BytesMut,
    read_state: Option<ReadState>,
    read_wire: BytesMut,
    read_plain: BytesMut,
    eof: bool,
}

impl BrookStream {
    fn new_client(
        inner: Box<dyn AsyncStream>,
        password: &[u8],
        client_info: &[u8],
        server_info: &[u8],
        client_nonce: [u8; NONCE_LEN],
        write_key: LessSafeKey,
        write_nonce: [u8; NONCE_LEN],
    ) -> Self {
        let _ = client_nonce;
        let _ = client_info;
        Self {
            inner,
            write_key,
            write_nonce,
            write_buf: BytesMut::with_capacity(4096),
            read_state: Some(ReadState::NeedNonce {
                password: password.to_vec(),
                info: server_info.to_vec(),
            }),
            read_wire: BytesMut::with_capacity(4096),
            read_plain: BytesMut::with_capacity(4096),
            eof: false,
        }
    }

    fn new_server(
        inner: Box<dyn AsyncStream>,
        read_key: LessSafeKey,
        read_nonce: [u8; NONCE_LEN],
        write_key: LessSafeKey,
        server_nonce: [u8; NONCE_LEN],
        initial_plain: Vec<u8>,
    ) -> Self {
        let mut write_buf = BytesMut::with_capacity(4096);
        write_buf.extend_from_slice(&server_nonce);
        let mut read_plain = BytesMut::with_capacity(initial_plain.len().max(4096));
        read_plain.extend_from_slice(&initial_plain);
        Self {
            inner,
            write_key,
            write_nonce: server_nonce,
            write_buf,
            read_state: Some(ReadState::NeedLen {
                key: read_key,
                nonce: read_nonce,
            }),
            read_wire: BytesMut::with_capacity(4096),
            read_plain,
            eof: false,
        }
    }
}

impl AsyncRead for BrookStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_plain.is_empty() {
                let n = this.read_plain.len().min(buf.remaining());
                buf.put_slice(&this.read_plain[..n]);
                this.read_plain.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            let need = match this.read_state.as_ref().unwrap() {
                ReadState::NeedNonce { .. } => NONCE_LEN,
                ReadState::NeedLen { .. } => 2 + TAG_LEN,
                ReadState::NeedBody { len, .. } => *len + TAG_LEN,
            };

            if this.read_wire.len() >= need {
                let state = this.read_state.take().unwrap();
                match state {
                    ReadState::NeedNonce { password, info } => {
                        let nonce: [u8; NONCE_LEN] = this.read_wire[..NONCE_LEN].try_into().unwrap();
                        this.read_wire.advance(NONCE_LEN);
                        let key = derive_brook_key(&password, &nonce, &info)?;
                        this.read_state = Some(ReadState::NeedLen { key, nonce });
                    }
                    ReadState::NeedLen { key, mut nonce } => {
                        let len = open_chunk_len(&key, &mut nonce, &this.read_wire[..2 + TAG_LEN])?;
                        this.read_wire.advance(2 + TAG_LEN);
                        this.read_state = Some(ReadState::NeedBody { key, nonce, len });
                    }
                    ReadState::NeedBody { key, mut nonce, len } => {
                        let plain = open_chunk_body(&key, &mut nonce, &this.read_wire[..len + TAG_LEN])?;
                        this.read_wire.advance(len + TAG_LEN);
                        this.read_plain.extend_from_slice(&plain);
                        this.read_state = Some(ReadState::NeedLen { key, nonce });
                    }
                }
                continue;
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if this.read_wire.is_empty() {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated Brook frame",
                        )));
                    }
                    this.read_wire.extend_from_slice(rbuf.filled());
                }
            }
        }
    }
}

impl AsyncWrite for BrookStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Brook stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(MAX_CHUNK_LEN);
        seal_chunk(&this.write_key, &mut this.write_nonce, &buf[..chunk_len], &mut this.write_buf)?;
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Brook stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Brook stream flush zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl AsyncPing for BrookStream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for BrookStream {}

#[derive(Debug)]
pub struct BrookTcpClientHandler {
    password: Vec<u8>,
    client_info: Vec<u8>,
    server_info: Vec<u8>,
}

impl BrookTcpClientHandler {
    pub fn new(password: String, client_info: String, server_info: String) -> Self {
        Self {
            password: password.into_bytes(),
            client_info: client_info.into_bytes(),
            server_info: server_info.into_bytes(),
        }
    }
}

#[async_trait]
impl TcpClientHandler for BrookTcpClientHandler {
    async fn setup_client_tcp_stream(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let mut client_nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut client_nonce);
        let write_key = derive_brook_key(&self.password, &client_nonce, &self.client_info)?;
        let mut write_nonce = client_nonce;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        let mut head = BytesMut::with_capacity(64);
        head.put_u32(now);
        encode_brook_addr(remote_location.location(), &mut head)?;

        let mut wire = BytesMut::with_capacity(NONCE_LEN + 2 + TAG_LEN + head.len() + TAG_LEN);
        wire.extend_from_slice(&client_nonce);
        seal_chunk(&write_key, &mut write_nonce, &head, &mut wire)?;

        client_stream.write_all(&wire).await?;
        client_stream.flush().await?;

        Ok(TcpClientSetupResult {
            client_stream: Box::new(BrookStream::new_client(
                client_stream,
                &self.password,
                &self.client_info,
                &self.server_info,
                client_nonce,
                write_key,
                write_nonce,
            )),
            early_data: None,
        })
    }
}

#[cfg(feature = "test-servers")]
#[derive(Debug)]
pub struct BrookTcpServerHandler {
    password: Vec<u8>,
    client_info: Vec<u8>,
    server_info: Vec<u8>,
    proxy_selector: Arc<ClientProxySelector>,
}

#[cfg(feature = "test-servers")]
impl BrookTcpServerHandler {
    pub fn new(
        password: String,
        client_info: String,
        server_info: String,
        proxy_selector: Arc<ClientProxySelector>,
    ) -> Self {
        Self {
            password: password.into_bytes(),
            client_info: client_info.into_bytes(),
            server_info: server_info.into_bytes(),
            proxy_selector,
        }
    }
}

#[cfg(feature = "test-servers")]
#[async_trait]
impl TcpServerHandler for BrookTcpServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let mut client_nonce = [0u8; NONCE_LEN];
        server_stream.read_exact(&mut client_nonce).await?;
        let read_key = derive_brook_key(&self.password, &client_nonce, &self.client_info)?;
        let mut read_nonce = client_nonce;

        let mut len_enc = [0u8; 2 + TAG_LEN];
        server_stream.read_exact(&mut len_enc).await?;
        let chunk_len = open_chunk_len(&read_key, &mut read_nonce, &len_enc)?;
        let mut body_enc = vec![0u8; chunk_len + TAG_LEN];
        server_stream.read_exact(&mut body_enc).await?;
        let first_plain = open_chunk_body(&read_key, &mut read_nonce, &body_enc)?;
        let (remote_location, remaining) = decode_brook_first_payload(&first_plain)?;

        let mut server_nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut server_nonce);
        let write_key = derive_brook_key(&self.password, &server_nonce, &self.server_info)?;

        Ok(TcpServerSetupResult::TcpForward {
            remote_location,
            stream: Box::new(BrookStream::new_server(
                server_stream,
                read_key,
                read_nonce,
                write_key,
                server_nonce,
                remaining,
            )),
            need_initial_flush: true,
            proxy_selector: self.proxy_selector.clone(),
            connection_success_response: None,
            connection_failure_response: None,
            initial_remote_data: None,
        })
    }
}
