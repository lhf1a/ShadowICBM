#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use aws_lc_rs::aead::{AES_128_GCM, CHACHA20_POLY1305, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncReadTargetedMessage,
    AsyncShutdownMessage, AsyncStream, AsyncTargetedMessageStream, AsyncWriteMessage,
    AsyncWriteSourcedMessage,
};
use crate::client_proxy_selector::ClientProxySelector;
use crate::prepend_stream::PrependStream;
use crate::slide_buffer::SlideBuffer;
use crate::sudoku_mask::{Mode, Prepared, SudokuStream, prepare_single};
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};
use crate::util::{allocate_vec, write_all};

const KIP_MAGIC: &[u8; 3] = b"kip";
const KIP_TYPE_CLIENT_HELLO: u8 = 0x01;
const KIP_TYPE_SERVER_HELLO: u8 = 0x02;
const KIP_TYPE_OPEN_TCP: u8 = 0x10;
const KIP_TYPE_START_UOT: u8 = 0x12;

const KIP_FEAT_OPEN_TCP: u32 = 1 << 0;
const KIP_FEAT_UOT: u32 = 1 << 2;
const KIP_FEAT_SUPPORTED: u32 = KIP_FEAT_OPEN_TCP | KIP_FEAT_UOT;

const KIP_MAX_PAYLOAD: usize = 64 * 1024;
const KIP_HANDSHAKE_SKEW_SECS: i64 = 60;

const RECORD_HEADER_SIZE: usize = 12; // epoch(u32 BE) || seq(u64 BE)
const RECORD_TAG_SIZE: usize = 16;
const RECORD_MAX_BODY: usize = 65_535;
const RECORD_MAX_EPOCH_JUMP: u32 = 8;
const KEY_UPDATE_AFTER_BYTES: u64 = 32 << 20; // 32 MiB

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const MAX_UOT_PAYLOAD: usize = 65_535;
const UOT_BUF_SIZE: usize = 65_535 + 300;
const MAX_HTTP_MASK_HEADER: usize = 8192;

fn default_aead() -> String {
    "chacha20-poly1305".to_owned()
}

fn default_table_type() -> String {
    "prefer_entropy".to_owned()
}

fn default_padding_min() -> u32 {
    5
}

fn default_padding_max() -> u32 {
    15
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SudokuConfig {
    pub key: String,
    #[serde(default = "default_aead")]
    pub aead_method: String,
    #[serde(default = "default_table_type")]
    pub table_type: String,
    #[serde(default = "default_padding_min")]
    pub padding_min: u32,
    #[serde(default = "default_padding_max")]
    pub padding_max: u32,
    #[serde(default = "default_true")]
    pub enable_pure_downlink: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_table: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_tables: Vec<String>,
    #[serde(default = "default_true")]
    pub http_mask: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_mask_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_mask_path_root: Option<String>,
}

impl std::fmt::Debug for SudokuConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SudokuConfig")
            .field("aead_method", &self.aead_method)
            .field("table_type", &self.table_type)
            .field("padding_min", &self.padding_min)
            .field("padding_max", &self.padding_max)
            .field("enable_pure_downlink", &self.enable_pure_downlink)
            .field("http_mask", &self.http_mask)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AeadKind {
    ChaCha20Poly1305,
    Aes128Gcm,
    None,
}

impl AeadKind {
    fn parse(raw: &str) -> io::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "none" => Ok(Self::None),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported Sudoku aead_method: {other}"),
            )),
        }
    }

    fn as_wire_str(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::None => "none",
        }
    }
}

fn parse_table_directions(table_type: &str) -> io::Result<(&'static str, &'static str)> {
    let norm = table_type.trim().to_ascii_lowercase();
    match norm.as_str() {
        "" | "entropy" | "prefer_entropy" => Ok(("prefer_entropy", "prefer_entropy")),
        "ascii" | "prefer_ascii" => Ok(("prefer_ascii", "prefer_ascii")),
        "up_ascii_down_entropy" => Ok(("prefer_ascii", "prefer_entropy")),
        "up_entropy_down_ascii" => Ok(("prefer_entropy", "prefer_ascii")),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid Sudoku table_type: {table_type}"),
        )),
    }
}

struct PreparedPair {
    uplink: Arc<Prepared>,
    downlink: Arc<Prepared>,
    downlink_mode: Mode,
    aead: AeadKind,
}

impl SudokuConfig {
    pub fn validate(&self) -> io::Result<()> {
        self.prepare_pair().map(|_| ())
    }

    fn prepare_pair(&self) -> io::Result<PreparedPair> {
        if self.key.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Sudoku key must not be empty",
            ));
        }
        let aead = AeadKind::parse(&self.aead_method)?;
        let (up_ascii, down_ascii) = parse_table_directions(&self.table_type)?;
        if self.padding_min > 100 || self.padding_max > 100 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Sudoku padding must be between 0 and 100",
            ));
        }
        let custom = self.custom_table.as_deref().unwrap_or("");
        let uplink = prepare_single(
            &self.key,
            up_ascii,
            custom,
            &self.custom_tables,
            self.padding_min,
            self.padding_max,
        )?;
        let downlink = if up_ascii == down_ascii {
            uplink.clone()
        } else {
            prepare_single(
                &self.key,
                down_ascii,
                custom,
                &self.custom_tables,
                self.padding_min,
                self.padding_max,
            )?
        };
        let downlink_mode = if self.enable_pure_downlink {
            Mode::Classic
        } else {
            Mode::Packed
        };
        Ok(PreparedPair {
            uplink,
            downlink,
            downlink_mode,
            aead,
        })
    }
}

// -----------------------------------------------------------------------------
// Legacy HTTP Mask
// -----------------------------------------------------------------------------

fn looks_like_http_request(peek4: &[u8]) -> bool {
    peek4.len() >= 4
        && matches!(
            &peek4[..4],
            b"GET " | b"POST" | b"HEAD" | b"PUT " | b"OPTI" | b"PATC" | b"DELE"
        )
}

async fn write_http_mask_header(
    stream: &mut Box<dyn AsyncStream>,
    host: &str,
    path_root: Option<&str>,
) -> io::Result<()> {
    let prefix = path_root
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("/{}", s.trim_matches('/')))
        .unwrap_or_default();
    let path = format!("{prefix}/api/v1/upload");
    let cl: u32 = rand::make_rng::<rand::rngs::StdRng>().random_range(16_384..=4_194_304);
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nContent-Type: application/octet-stream\r\nContent-Length: {cl}\r\nConnection: keep-alive\r\n\r\n"
    );
    write_all(stream, req.as_bytes()).await?;
    stream.flush().await
}

async fn consume_optional_http_mask(
    mut stream: Box<dyn AsyncStream>,
) -> io::Result<Box<dyn AsyncStream>> {
    let mut peek = [0u8; 4];
    stream.read_exact(&mut peek).await?;
    if !looks_like_http_request(&peek) {
        return Ok(Box::new(PrependStream::new(
            stream,
            Some(Box::from(peek.as_slice())),
        )));
    }
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(&peek);
    let mut tmp = [0u8; 512];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(pos + 4);
            return Ok(if rest.is_empty() {
                stream
            } else {
                Box::new(PrependStream::new(stream, Some(rest.into_boxed_slice())))
            });
        }
        if buf.len() >= MAX_HTTP_MASK_HEADER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Sudoku HTTP mask header too large",
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF inside Sudoku HTTP mask header",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

// -----------------------------------------------------------------------------
// Key Derivation & KIP Wire Messages
// -----------------------------------------------------------------------------

struct Key32;
impl KeyType for Key32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf_expand_32(prk: &Prk, info: &[u8]) -> io::Result<[u8; 32]> {
    let infos = [info];
    let okm = prk
        .expand(&infos, Key32)
        .map_err(|_| io::Error::other("Sudoku HKDF expand failed"))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| io::Error::other("Sudoku HKDF fill failed"))?;
    Ok(out)
}

fn derive_psk_directional_bases(psk: &str) -> io::Result<([u8; 32], [u8; 32])> {
    let sum = digest(&SHA256, psk.as_bytes());
    let prk = Prk::new_less_safe(HKDF_SHA256, sum.as_ref());
    let c2s = hkdf_expand_32(&prk, b"sudoku-psk-c2s")?;
    let s2c = hkdf_expand_32(&prk, b"sudoku-psk-s2c")?;
    Ok((c2s, s2c))
}

fn derive_session_directional_bases(
    psk: &str,
    shared: &[u8],
    nonce: &[u8; 16],
) -> io::Result<([u8; 32], [u8; 32])> {
    let sum = digest(&SHA256, psk.as_bytes());
    let salt = Salt::new(HKDF_SHA256, sum.as_ref());
    let mut ikm = Vec::with_capacity(shared.len() + nonce.len());
    ikm.extend_from_slice(shared);
    ikm.extend_from_slice(nonce);
    let prk = salt.extract(&ikm);
    let c2s = hkdf_expand_32(&prk, b"sudoku-session-c2s")?;
    let s2c = hkdf_expand_32(&prk, b"sudoku-session-s2c")?;
    Ok((c2s, s2c))
}

fn kip_user_hash(psk: &str) -> [u8; 8] {
    let sum = digest(&SHA256, psk.trim().as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&sum.as_ref()[..8]);
    out
}

async fn write_kip_message<W: AsyncWrite + Unpin>(
    w: &mut W,
    typ: u8,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > KIP_MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "KIP payload too large",
        ));
    }
    let mut hdr = [0u8; 6];
    hdr[..3].copy_from_slice(KIP_MAGIC);
    hdr[3] = typ;
    hdr[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    w.write_all(&hdr).await?;
    if !payload.is_empty() {
        w.write_all(payload).await?;
    }
    w.flush().await
}

async fn read_kip_message<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 6];
    r.read_exact(&mut hdr).await?;
    if &hdr[..3] != KIP_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad KIP magic"));
    }
    let typ = hdr[3];
    let len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
    if len > KIP_MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "KIP payload exceeds limit",
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok((typ, payload))
}

// -----------------------------------------------------------------------------
// AEAD RecordConn Stream (exact match to pkg/crypto/record_conn.go)
// -----------------------------------------------------------------------------

fn derive_epoch_key(base: &[u8; 32], epoch: u32, kind: AeadKind) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, base);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"sudoku-record:");
    ctx.update(kind.as_wire_str().as_bytes());
    ctx.update(&epoch.to_be_bytes());
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn build_aead_key(base: &[u8; 32], epoch: u32, kind: AeadKind) -> io::Result<LessSafeKey> {
    let derived = derive_epoch_key(base, epoch, kind);
    let (alg, key_slice) = match kind {
        AeadKind::Aes128Gcm => (&AES_128_GCM, &derived[..16]),
        AeadKind::ChaCha20Poly1305 => (&CHACHA20_POLY1305, &derived[..32]),
        AeadKind::None => unreachable!(),
    };
    let unbound = UnboundKey::new(alg, key_slice)
        .map_err(|_| io::Error::other("Sudoku AEAD key init failed"))?;
    Ok(LessSafeKey::new(unbound))
}

fn random_non_zero_u32(rng: &mut impl rand::Rng) -> u32 {
    loop {
        let v: u32 = rng.random();
        if v != 0 && v != u32::MAX {
            return v;
        }
    }
}

fn random_non_zero_u64(rng: &mut impl rand::Rng) -> u64 {
    loop {
        let v: u64 = rng.random();
        if v != 0 && v != u64::MAX {
            return v;
        }
    }
}

enum ReadPhase {
    Length { buf: [u8; 2], pos: usize },
    Body { len: usize, pos: usize },
    Plain,
}

struct SudokuRecordStream {
    inner: Box<dyn AsyncStream>,
    kind: AeadKind,

    base_send: [u8; 32],
    base_recv: [u8; 32],
    send_aead: Option<(u32, LessSafeKey)>,
    recv_aead: Option<(u32, LessSafeKey)>,

    send_epoch: u32,
    send_seq: u64,
    send_bytes: u64,
    send_epoch_updates: u32,

    recv_epoch: u32,
    recv_seq: u64,
    recv_initialized: bool,

    write_buf: Vec<u8>,
    write_pos: usize,
    write_len: usize,
    write_plain_len: usize,

    read_phase: ReadPhase,
    read_buf: Vec<u8>,
    read_plain_start: usize,
    read_plain_end: usize,
}

impl SudokuRecordStream {
    fn new(
        inner: Box<dyn AsyncStream>,
        kind: AeadKind,
        base_send: [u8; 32],
        base_recv: [u8; 32],
    ) -> Self {
        let mut rng = rand::make_rng::<rand::rngs::StdRng>();
        let send_epoch = random_non_zero_u32(&mut rng);
        let send_seq = random_non_zero_u64(&mut rng);
        Self {
            inner,
            kind,
            base_send,
            base_recv,
            send_aead: None,
            recv_aead: None,
            send_epoch,
            send_seq,
            send_bytes: 0,
            send_epoch_updates: 0,
            recv_epoch: 0,
            recv_seq: 0,
            recv_initialized: false,
            write_buf: vec![0u8; 2 + RECORD_MAX_BODY],
            write_pos: 0,
            write_len: 0,
            write_plain_len: 0,
            read_phase: ReadPhase::Length {
                buf: [0; 2],
                pos: 0,
            },
            read_buf: vec![0u8; RECORD_MAX_BODY],
            read_plain_start: 0,
            read_plain_end: 0,
        }
    }

    fn rekey(&mut self, base_send: [u8; 32], base_recv: [u8; 32]) {
        let mut rng = rand::make_rng::<rand::rngs::StdRng>();
        self.base_send = base_send;
        self.base_recv = base_recv;
        self.send_aead = None;
        self.recv_aead = None;
        self.send_epoch = random_non_zero_u32(&mut rng);
        self.send_seq = random_non_zero_u64(&mut rng);
        self.send_bytes = 0;
        self.send_epoch_updates = 0;
        self.recv_epoch = 0;
        self.recv_seq = 0;
        self.recv_initialized = false;
        self.read_phase = ReadPhase::Length {
            buf: [0; 2],
            pos: 0,
        };
        self.read_plain_start = 0;
        self.read_plain_end = 0;
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_len {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..self.write_len])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Sudoku inner write returned 0",
                )));
            }
            self.write_pos += n;
        }
        self.write_pos = 0;
        self.write_len = 0;
        Poll::Ready(Ok(()))
    }

    fn seal_record(&mut self, plaintext: &[u8]) -> io::Result<usize> {
        let max_plain = RECORD_MAX_BODY - RECORD_HEADER_SIZE - RECORD_TAG_SIZE;
        let n = plaintext.len().min(max_plain);

        if self.send_aead.as_ref().is_none_or(|(e, _)| *e != self.send_epoch) {
            let key = build_aead_key(&self.base_send, self.send_epoch, self.kind)?;
            self.send_aead = Some((self.send_epoch, key));
        }
        let key = &self.send_aead.as_ref().unwrap().1;

        let mut header = [0u8; RECORD_HEADER_SIZE];
        header[..4].copy_from_slice(&self.send_epoch.to_be_bytes());
        header[4..12].copy_from_slice(&self.send_seq.to_be_bytes());
        self.send_seq = self.send_seq.wrapping_add(1);

        let body_len = RECORD_HEADER_SIZE + n + RECORD_TAG_SIZE;
        self.write_buf[..2].copy_from_slice(&(body_len as u16).to_be_bytes());
        self.write_buf[2..2 + RECORD_HEADER_SIZE].copy_from_slice(&header);
        let ct_start = 2 + RECORD_HEADER_SIZE;
        self.write_buf[ct_start..ct_start + n].copy_from_slice(&plaintext[..n]);

        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(header),
                Aad::from(&header),
                &mut self.write_buf[ct_start..ct_start + n],
            )
            .map_err(|_| io::Error::other("Sudoku AEAD seal failed"))?;
        self.write_buf[ct_start + n..ct_start + n + RECORD_TAG_SIZE]
            .copy_from_slice(tag.as_ref());

        self.write_pos = 0;
        self.write_len = 2 + body_len;

        self.send_bytes += n as u64;
        let threshold = KEY_UPDATE_AFTER_BYTES * u64::from(self.send_epoch_updates + 1);
        if self.send_bytes >= threshold {
            self.send_epoch = self.send_epoch.wrapping_add(1);
            self.send_epoch_updates += 1;
            let mut rng = rand::make_rng::<rand::rngs::StdRng>();
            self.send_seq = random_non_zero_u64(&mut rng);
        }

        Ok(n)
    }
}

impl AsyncRead for SudokuRecordStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.kind == AeadKind::None {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = &mut *self;
        loop {
            match &mut this.read_phase {
                ReadPhase::Plain => {
                    let avail = this.read_plain_end - this.read_plain_start;
                    let take = avail.min(buf.remaining());
                    buf.put_slice(
                        &this.read_buf[this.read_plain_start..this.read_plain_start + take],
                    );
                    this.read_plain_start += take;
                    if this.read_plain_start >= this.read_plain_end {
                        this.read_phase = ReadPhase::Length {
                            buf: [0; 2],
                            pos: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadPhase::Length { buf: len_buf, pos } => {
                    while *pos < 2 {
                        let mut rb = ReadBuf::new(&mut len_buf[*pos..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            if *pos == 0 {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Sudoku record length",
                            )));
                        }
                        *pos += n;
                    }
                    let body_len = u16::from_be_bytes(*len_buf) as usize;
                    if body_len < RECORD_HEADER_SIZE + RECORD_TAG_SIZE || body_len > RECORD_MAX_BODY
                    {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid Sudoku record length: {body_len}"),
                        )));
                    }
                    this.read_phase = ReadPhase::Body {
                        len: body_len,
                        pos: 0,
                    };
                }
                ReadPhase::Body { len, pos } => {
                    let target_len = *len;
                    while *pos < target_len {
                        let mut rb = ReadBuf::new(&mut this.read_buf[*pos..target_len]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated Sudoku record body",
                            )));
                        }
                        *pos += n;
                    }

                    let mut header = [0u8; RECORD_HEADER_SIZE];
                    header.copy_from_slice(&this.read_buf[..RECORD_HEADER_SIZE]);
                    let epoch = u32::from_be_bytes(header[..4].try_into().unwrap());
                    let seq = u64::from_be_bytes(header[4..12].try_into().unwrap());

                    if this.recv_initialized {
                        if epoch < this.recv_epoch {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Sudoku replayed epoch",
                            )));
                        }
                        if epoch == this.recv_epoch && seq != this.recv_seq {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Sudoku out-of-order seq",
                            )));
                        }
                        if epoch > this.recv_epoch && epoch - this.recv_epoch > RECORD_MAX_EPOCH_JUMP
                        {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Sudoku epoch jump too large",
                            )));
                        }
                    }

                    if this.recv_aead.as_ref().is_none_or(|(e, _)| *e != epoch) {
                        let key = build_aead_key(&this.base_recv, epoch, this.kind)?;
                        this.recv_aead = Some((epoch, key));
                    }
                    let key = &this.recv_aead.as_ref().unwrap().1;
                    let plain = key
                        .open_in_place(
                            Nonce::assume_unique_for_key(header),
                            Aad::from(&header),
                            &mut this.read_buf[RECORD_HEADER_SIZE..target_len],
                        )
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Sudoku AEAD decryption failed",
                            )
                        })?;
                    let plain_len = plain.len();
                    this.recv_epoch = epoch;
                    this.recv_seq = seq.wrapping_add(1);
                    this.recv_initialized = true;
                    this.read_plain_start = RECORD_HEADER_SIZE;
                    this.read_plain_end = RECORD_HEADER_SIZE + plain_len;
                    this.read_phase = ReadPhase::Plain;
                }
            }
        }
    }
}

impl AsyncWrite for SudokuRecordStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.kind == AeadKind::None {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_pos == self.write_len {
            let n = self.seal_record(buf)?;
            self.write_plain_len = n;
        }
        ready!(self.poll_drain_write(cx))?;
        let written = self.write_plain_len;
        self.write_plain_len = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.kind != AeadKind::None {
            ready!(self.poll_drain_write(cx))?;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.kind != AeadKind::None {
            ready!(self.poll_drain_write(cx))?;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncPing for SudokuRecordStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for SudokuRecordStream {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr()
    }
}

// -----------------------------------------------------------------------------
// SOCKS5 Address Encoding & UoT Stream
// -----------------------------------------------------------------------------

fn encode_socks5_location(loc: &NetLocation, out: &mut Vec<u8>) -> io::Result<()> {
    match loc.address() {
        Address::Ipv4(ip) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ipv6(ip) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
        Address::Hostname(host) => {
            let len: u8 = host.len().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "hostname exceeds 255 bytes")
            })?;
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty Sudoku target hostname",
                ));
            }
            out.push(ATYP_DOMAIN);
            out.push(len);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&loc.port().to_be_bytes());
    Ok(())
}

fn parse_socks5_location(data: &[u8]) -> io::Result<Option<(NetLocation, usize)>> {
    if data.is_empty() {
        return Ok(None);
    }
    let atyp = data[0];
    let (addr, end_addr) = match atyp {
        ATYP_IPV4 => {
            if data.len() < 1 + 4 + 2 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            (Address::Ipv4(ip), 5)
        }
        ATYP_IPV6 => {
            if data.len() < 1 + 16 + 2 {
                return Ok(None);
            }
            let octets: [u8; 16] = data[1..17].try_into().unwrap();
            (Address::Ipv6(Ipv6Addr::from(octets)), 17)
        }
        ATYP_DOMAIN => {
            if data.len() < 2 {
                return Ok(None);
            }
            let dlen = data[1] as usize;
            if dlen == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "zero domain length in Sudoku address",
                ));
            }
            if data.len() < 2 + dlen + 2 {
                return Ok(None);
            }
            let host = std::str::from_utf8(&data[2..2 + dlen]).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 domain")
            })?;
            (Address::from(host)?, 2 + dlen)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown Sudoku address atyp 0x{other:02x}"),
            ));
        }
    };
    let port = u16::from_be_bytes([data[end_addr], data[end_addr + 1]]);
    Ok(Some((NetLocation::new(addr, port), end_addr + 2)))
}

struct SudokuUotStream {
    stream: Box<dyn AsyncStream>,
    fixed_target: Option<NetLocation>,
    read_buf: SlideBuffer,
    write_buf: Box<[u8]>,
    write_len: usize,
    write_sent: usize,
    need_flush: bool,
    eof: bool,
}

impl SudokuUotStream {
    fn new_client(stream: Box<dyn AsyncStream>, target: NetLocation) -> Self {
        Self::new(stream, Some(target))
    }

    fn new_server(stream: Box<dyn AsyncStream>) -> Self {
        Self::new(stream, None)
    }

    fn new(stream: Box<dyn AsyncStream>, fixed_target: Option<NetLocation>) -> Self {
        Self {
            stream,
            fixed_target,
            read_buf: SlideBuffer::new(4 + UOT_BUF_SIZE),
            write_buf: allocate_vec(4 + UOT_BUF_SIZE).into_boxed_slice(),
            write_len: 0,
            write_sent: 0,
            need_flush: false,
            eof: false,
        }
    }

    fn poll_read_frame(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<NetLocation>> {
        if self.eof {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Sudoku UoT EOF",
            )));
        }
        loop {
            if self.read_buf.len() >= 4 {
                let slice = self.read_buf.as_slice();
                let addr_len = u16::from_be_bytes([slice[0], slice[1]]) as usize;
                let payload_len = u16::from_be_bytes([slice[2], slice[3]]) as usize;
                if addr_len == 0 || addr_len > 300 || payload_len > MAX_UOT_PAYLOAD {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid Sudoku UoT header",
                    )));
                }
                let total = 4 + addr_len + payload_len;
                if self.read_buf.len() >= total {
                    let (loc, consumed) = parse_socks5_location(&slice[4..4 + addr_len])?
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "truncated UoT address")
                        })?;
                    if consumed != addr_len {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Sudoku UoT address length mismatch",
                        )));
                    }
                    if buf.remaining() < payload_len {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "UDP read buffer too small",
                        )));
                    }
                    buf.put_slice(&slice[4 + addr_len..total]);
                    self.read_buf.consume(total);
                    return Poll::Ready(Ok(loc));
                }
            }
            self.read_buf.maybe_compact(4096);
            let mut rb = ReadBuf::new(self.read_buf.write_slice());
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                self.eof = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Sudoku UoT closed",
                )));
            }
            self.read_buf.advance_write(n);
        }
    }

    fn queue_frame(&mut self, loc: &NetLocation, payload: &[u8]) -> io::Result<()> {
        if payload.len() > MAX_UOT_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Sudoku UoT payload exceeds 65535 bytes",
            ));
        }
        let mut addr_bytes = Vec::with_capacity(32);
        encode_socks5_location(loc, &mut addr_bytes)?;
        let total = 4 + addr_bytes.len() + payload.len();
        self.write_buf[0..2].copy_from_slice(&(addr_bytes.len() as u16).to_be_bytes());
        self.write_buf[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        self.write_buf[4..4 + addr_bytes.len()].copy_from_slice(&addr_bytes);
        self.write_buf[4 + addr_bytes.len()..total].copy_from_slice(payload);
        self.write_len = total;
        self.write_sent = 0;
        self.need_flush = true;
        Ok(())
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_sent < self.write_len {
            let n = ready!(
                Pin::new(&mut self.stream).poll_write(cx, &self.write_buf[self.write_sent..self.write_len])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Sudoku UoT write returned 0",
                )));
            }
            self.write_sent += n;
        }
        self.write_len = 0;
        self.write_sent = 0;
        if self.need_flush {
            ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
            self.need_flush = false;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncReadMessage for SudokuUotStream {
    fn read_message_eof_on_empty(&self) -> bool {
        false
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read_frame(cx, buf).map(|r| r.map(|_| ()))
    }
}

impl AsyncWriteMessage for SudokuUotStream {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        let target = self
            .fixed_target
            .clone()
            .ok_or_else(|| io::Error::other("missing Sudoku UoT target"))?;
        self.queue_frame(&target, buf)?;
        self.poll_drain(cx)
    }
}

impl AsyncReadTargetedMessage for SudokuUotStream {
    fn targeted_eof_on_empty(&self) -> bool {
        false
    }

    fn poll_read_targeted_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<NetLocation>> {
        self.poll_read_frame(cx, buf)
    }
}

impl AsyncWriteSourcedMessage for SudokuUotStream {
    fn poll_write_sourced_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
        source: &NetLocation,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        self.queue_frame(source, buf)?;
        self.poll_drain(cx)
    }
}

impl AsyncFlushMessage for SudokuUotStream {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_drain(cx)
    }
}

impl AsyncShutdownMessage for SudokuUotStream {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncPing for SudokuUotStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for SudokuUotStream {}
impl AsyncTargetedMessageStream for SudokuUotStream {}

// -----------------------------------------------------------------------------
// Client & Server Handshake + Handlers
// -----------------------------------------------------------------------------

fn unix_secs_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

async fn client_handshake(
    mut stream: Box<dyn AsyncStream>,
    config: &SudokuConfig,
    prepared: &PreparedPair,
    fallback_host: &str,
) -> io::Result<SudokuRecordStream> {
    if config.http_mask {
        let host = config
            .http_mask_host
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(fallback_host);
        write_http_mask_header(&mut stream, host, config.http_mask_path_root.as_deref()).await?;
    }

    let obfs = Box::new(SudokuStream::new_directional(
        stream,
        prepared.uplink.clone(),
        Mode::Classic,
        prepared.downlink.clone(),
        prepared.downlink_mode,
    ));

    let (psk_c2s, psk_s2c) = derive_psk_directional_bases(&config.key)?;
    let mut rc = SudokuRecordStream::new(obfs, prepared.aead, psk_c2s, psk_s2c);

    let rng_sys = SystemRandom::new();
    let ephemeral = agreement::PrivateKey::generate(&agreement::X25519)
        .map_err(|_| io::Error::other("X25519 keygen failed"))?;
    let client_pub = ephemeral
        .compute_public_key()
        .map_err(|_| io::Error::other("X25519 public key failed"))?;

    let mut nonce = [0u8; 16];
    rng_sys
        .fill(&mut nonce)
        .map_err(|_| io::Error::other("RNG failed"))?;

    let mut hello = Vec::with_capacity(8 + 8 + 16 + 32 + 4);
    hello.extend_from_slice(&unix_secs_now().to_be_bytes());
    hello.extend_from_slice(&kip_user_hash(&config.key));
    hello.extend_from_slice(&nonce);
    hello.extend_from_slice(client_pub.as_ref());
    hello.extend_from_slice(&KIP_FEAT_SUPPORTED.to_be_bytes());

    write_kip_message(&mut rc, KIP_TYPE_CLIENT_HELLO, &hello).await?;

    let (typ, resp) = read_kip_message(&mut rc).await?;
    if typ != KIP_TYPE_SERVER_HELLO || resp.len() != 16 + 32 + 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Sudoku KIP ServerHello",
        ));
    }
    if resp[..16] != nonce {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Sudoku KIP handshake nonce mismatch",
        ));
    }
    let server_pub = agreement::UnparsedPublicKey::new(&agreement::X25519, &resp[16..48]);
    let shared = agreement::agree(&ephemeral, server_pub, io::Error::other("X25519 agree failed"), |s| {
        Ok(s.to_vec())
    })?;
    let (sess_c2s, sess_s2c) = derive_session_directional_bases(&config.key, &shared, &nonce)?;
    rc.rekey(sess_c2s, sess_s2c);
    Ok(rc)
}

pub struct SudokuTcpClientHandler {
    config: SudokuConfig,
    prepared: PreparedPair,
    fallback_host: String,
}

impl std::fmt::Debug for SudokuTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SudokuTcpClientHandler")
            .field("config", &self.config)
            .finish()
    }
}

impl SudokuTcpClientHandler {
    pub fn new(config: SudokuConfig, fallback_host: String) -> io::Result<Self> {
        let prepared = config.prepare_pair()?;
        Ok(Self {
            config,
            prepared,
            fallback_host,
        })
    }
}

#[async_trait]
impl TcpClientHandler for SudokuTcpClientHandler {
    fn supports_udp_over_tcp(&self) -> bool {
        true
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let mut rc = client_handshake(
            client_stream,
            &self.config,
            &self.prepared,
            &self.fallback_host,
        )
        .await?;
        let mut addr = Vec::with_capacity(32);
        encode_socks5_location(remote_location.location(), &mut addr)?;
        write_kip_message(&mut rc, KIP_TYPE_OPEN_TCP, &addr).await?;
        Ok(TcpClientSetupResult {
            client_stream: Box::new(rc),
            early_data: None,
        })
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let mut rc = client_handshake(
            client_stream,
            &self.config,
            &self.prepared,
            &self.fallback_host,
        )
        .await?;
        write_kip_message(&mut rc, KIP_TYPE_START_UOT, &[]).await?;
        Ok(Box::new(SudokuUotStream::new_client(
            Box::new(rc),
            target.location().clone(),
        )))
    }
}

#[cfg(feature = "test-servers")]
pub struct SudokuTcpServerHandler {
    config: SudokuConfig,
    prepared: PreparedPair,
    selector: Arc<ClientProxySelector>,
}

#[cfg(feature = "test-servers")]
impl std::fmt::Debug for SudokuTcpServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SudokuTcpServerHandler")
            .field("config", &self.config)
            .finish()
    }
}

#[cfg(feature = "test-servers")]
impl SudokuTcpServerHandler {
    pub fn new(config: SudokuConfig, selector: Arc<ClientProxySelector>) -> io::Result<Self> {
        let prepared = config.prepare_pair()?;
        Ok(Self {
            config,
            prepared,
            selector,
        })
    }
}

#[cfg(feature = "test-servers")]
#[async_trait]
impl TcpServerHandler for SudokuTcpServerHandler {
    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let stream = consume_optional_http_mask(server_stream).await?;
        let obfs = Box::new(SudokuStream::new_directional(
            stream,
            self.prepared.downlink.clone(),
            self.prepared.downlink_mode,
            self.prepared.uplink.clone(),
            Mode::Classic,
        ));
        let (psk_c2s, psk_s2c) = derive_psk_directional_bases(&self.config.key)?;
        // Server sends with psk_s2c and receives with psk_c2s.
        let mut rc = SudokuRecordStream::new(obfs, self.prepared.aead, psk_s2c, psk_c2s);

        let (typ, hello) = read_kip_message(&mut rc).await?;
        if typ != KIP_TYPE_CLIENT_HELLO || hello.len() < 8 + 8 + 16 + 32 + 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Sudoku KIP ClientHello",
            ));
        }
        let ts = i64::from_be_bytes(hello[0..8].try_into().unwrap());
        if (unix_secs_now() - ts).abs() > KIP_HANDSHAKE_SKEW_SECS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Sudoku KIP ClientHello timestamp skew",
            ));
        }
        let expected_hash = kip_user_hash(&self.config.key);
        if !bool::from(hello[8..16].ct_eq(&expected_hash)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Sudoku KIP user hash mismatch",
            ));
        }
        let nonce: [u8; 16] = hello[16..32].try_into().unwrap();
        let client_pub = &hello[32..64];
        let client_feats = u32::from_be_bytes(hello[64..68].try_into().unwrap());
        let selected_feats = client_feats & KIP_FEAT_SUPPORTED;

        let ephemeral = agreement::PrivateKey::generate(&agreement::X25519)
            .map_err(|_| io::Error::other("X25519 keygen failed"))?;
        let server_pub = ephemeral
            .compute_public_key()
            .map_err(|_| io::Error::other("X25519 public key failed"))?;

        let mut resp = Vec::with_capacity(16 + 32 + 4);
        resp.extend_from_slice(&nonce);
        resp.extend_from_slice(server_pub.as_ref());
        resp.extend_from_slice(&selected_feats.to_be_bytes());
        write_kip_message(&mut rc, KIP_TYPE_SERVER_HELLO, &resp).await?;

        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, client_pub);
        let shared =
            agreement::agree(&ephemeral, peer, io::Error::other("X25519 agree failed"), |s| {
                Ok(s.to_vec())
            })?;
        let (sess_c2s, sess_s2c) = derive_session_directional_bases(&self.config.key, &shared, &nonce)?;
        rc.rekey(sess_s2c, sess_c2s);

        let (cmd, payload) = read_kip_message(&mut rc).await?;
        match cmd {
            KIP_TYPE_OPEN_TCP => {
                let (remote_location, consumed) = parse_socks5_location(&payload)?
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated OpenTCP"))?;
                if consumed != payload.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing bytes in Sudoku OpenTCP",
                    ));
                }
                Ok(TcpServerSetupResult::TcpForward {
                    remote_location,
                    stream: Box::new(rc),
                    need_initial_flush: true,
                    connection_success_response: None,
                    connection_failure_response: None,
                    initial_remote_data: None,
                    proxy_selector: self.selector.clone(),
                })
            }
            KIP_TYPE_START_UOT => Ok(TcpServerSetupResult::MultiDirectionalUdp {
                need_initial_flush: true,
                stream: Box::new(SudokuUotStream::new_server(Box::new(rc))),
                proxy_selector: self.selector.clone(),
            }),
            other => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported Sudoku KIP command 0x{other:02x}"),
            )),
        }
    }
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

    fn base_cfg(pure: bool, aead: &str, table_type: &str, http_mask: bool) -> SudokuConfig {
        SudokuConfig {
            key: "sudoku-test-psk-key".to_owned(),
            aead_method: aead.to_owned(),
            table_type: table_type.to_owned(),
            padding_min: 5,
            padding_max: 15,
            enable_pure_downlink: pure,
            custom_table: None,
            custom_tables: Vec::new(),
            http_mask,
            http_mask_host: Some("cdn.example.com".to_owned()),
            http_mask_path_root: Some("v1".to_owned()),
        }
    }

    #[tokio::test]
    async fn sudoku_pure_and_packed_tcp_and_uot_roundtrip() {
        let selector = Arc::new(ClientProxySelector::new(vec![]));
        let target = NetLocation::from_str("example.com:443", None).unwrap();

        for (pure, aead, table, mask) in [
            (true, "chacha20-poly1305", "prefer_entropy", true),
            (false, "aes-128-gcm", "up_ascii_down_entropy", false),
        ] {
            let cfg = base_cfg(pure, aead, table, mask);
            let client = SudokuTcpClientHandler::new(cfg.clone(), "127.0.0.1:443".into()).unwrap();
            let server = SudokuTcpServerHandler::new(cfg, selector.clone()).unwrap();

            // TCP handshake + bidirectional data
            let (c_stream, s_stream) = tokio::io::duplex(64 * 1024);
            let (c_res, s_res) = tokio::join!(
                client.setup_client_tcp_stream(
                    Box::new(TestDuplex(c_stream)),
                    ResolvedLocation::new(target.clone())
                ),
                server.setup_server_stream(Box::new(TestDuplex(s_stream))),
            );
            let mut c_io = c_res.unwrap().client_stream;
            let TcpServerSetupResult::TcpForward {
                remote_location,
                stream: mut s_io,
                ..
            } = s_res.unwrap()
            else {
                panic!("expected TcpForward");
            };
            assert_eq!(remote_location, target);

            c_io.write_all(b"sudoku-up").await.unwrap();
            c_io.flush().await.unwrap();
            let mut up = [0u8; 9];
            s_io.read_exact(&mut up).await.unwrap();
            assert_eq!(&up, b"sudoku-up");

            s_io.write_all(b"sudoku-down").await.unwrap();
            s_io.flush().await.unwrap();
            let mut down = [0u8; 11];
            c_io.read_exact(&mut down).await.unwrap();
            assert_eq!(&down, b"sudoku-down");

            // UoT roundtrip
            let (c_udp, s_udp) = tokio::io::duplex(64 * 1024);
            let udp_target = NetLocation::from_str("8.8.8.8:53", None).unwrap();
            let (cu, su) = tokio::join!(
                client.setup_client_udp_bidirectional(
                    Box::new(TestDuplex(c_udp)),
                    ResolvedLocation::new(udp_target.clone())
                ),
                server.setup_server_stream(Box::new(TestDuplex(s_udp))),
            );
            let mut cu = cu.unwrap();
            let TcpServerSetupResult::MultiDirectionalUdp { stream: mut su, .. } = su.unwrap()
            else {
                panic!("expected MultiDirectionalUdp");
            };

            futures::future::poll_fn(|cx| Pin::new(&mut *cu).poll_write_message(cx, b"dns-q"))
                .await
                .unwrap();
            let mut rbuf = [0u8; 64];
            let mut rb = ReadBuf::new(&mut rbuf);
            let dst = futures::future::poll_fn(|cx| {
                Pin::new(&mut *su).poll_read_targeted_message(cx, &mut rb)
            })
            .await
            .unwrap();
            assert_eq!(dst, udp_target);
            assert_eq!(rb.filled(), b"dns-q");

            futures::future::poll_fn(|cx| {
                Pin::new(&mut *su).poll_write_sourced_message(cx, b"dns-a", &udp_target)
            })
            .await
            .unwrap();
            let mut cbuf = [0u8; 64];
            let mut crb = ReadBuf::new(&mut cbuf);
            futures::future::poll_fn(|cx| Pin::new(&mut *cu).poll_read_message(cx, &mut crb))
                .await
                .unwrap();
            assert_eq!(crb.filled(), b"dns-a");
        }
    }
}
