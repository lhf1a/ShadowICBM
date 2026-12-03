#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use aws_lc_rs::cipher::{
    AES_128, AES_192, AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::hmac;
use bytes::{Buf, BufMut, BytesMut};
use md5::{Digest as _, Md5};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncPing, AsyncStream};
use crate::client_proxy_selector::ClientProxySelector;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

fn default_origin() -> String {
    "origin".to_owned()
}

fn default_plain() -> String {
    "plain".to_owned()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SsrConfig {
    pub method: String,
    pub password: String,
    #[serde(default = "default_origin")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_param: Option<String>,
    #[serde(default = "default_plain")]
    pub obfs: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_param: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CipherKind {
    None,
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
    ChaCha20,
    ChaCha20Ietf,
    Rc4Md5,
}

impl CipherKind {
    fn parse(raw: &str) -> io::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "plain" => Ok(Self::None),
            "aes-128-cfb" => Ok(Self::Aes128Cfb),
            "aes-192-cfb" => Ok(Self::Aes192Cfb),
            "aes-256-cfb" => Ok(Self::Aes256Cfb),
            "aes-128-ctr" => Ok(Self::Aes128Ctr),
            "aes-192-ctr" => Ok(Self::Aes192Ctr),
            "aes-256-ctr" => Ok(Self::Aes256Ctr),
            "chacha20" => Ok(Self::ChaCha20),
            "chacha20-ietf" => Ok(Self::ChaCha20Ietf),
            "rc4-md5" => Ok(Self::Rc4Md5),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported SSR cipher: {other}"),
            )),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Aes128Cfb | Self::Aes128Ctr | Self::Rc4Md5 => 16,
            Self::Aes192Cfb | Self::Aes192Ctr => 24,
            Self::Aes256Cfb | Self::Aes256Ctr | Self::ChaCha20 | Self::ChaCha20Ietf => 32,
        }
    }

    fn iv_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::ChaCha20 => 8,
            Self::ChaCha20Ietf => 12,
            Self::Aes128Cfb
            | Self::Aes192Cfb
            | Self::Aes256Cfb
            | Self::Aes128Ctr
            | Self::Aes192Ctr
            | Self::Aes256Ctr
            | Self::Rc4Md5 => 16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtocolKind {
    Origin,
    AuthSha1V4,
    AuthAes128Md5,
    AuthAes128Sha1,
}

impl ProtocolKind {
    fn parse(raw: &str) -> io::Result<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        let norm = norm.strip_suffix("_compatible").unwrap_or(&norm);
        match norm {
            "" | "origin" => Ok(Self::Origin),
            "auth_sha1_v4" => Ok(Self::AuthSha1V4),
            "auth_aes128_md5" => Ok(Self::AuthAes128Md5),
            "auth_aes128_sha1" => Ok(Self::AuthAes128Sha1),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported SSR protocol: {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObfsKind {
    Plain,
    HttpSimple,
    HttpPost,
    Tls12TicketAuth,
}

impl ObfsKind {
    fn parse(raw: &str) -> io::Result<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        let norm = norm.strip_suffix("_compatible").unwrap_or(&norm);
        match norm {
            "" | "plain" => Ok(Self::Plain),
            "http_simple" => Ok(Self::HttpSimple),
            "http_post" => Ok(Self::HttpPost),
            "tls1.2_ticket_auth" => Ok(Self::Tls12TicketAuth),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported SSR obfs: {other}"),
            )),
        }
    }
}

impl SsrConfig {
    pub fn validate(&self) -> io::Result<()> {
        CipherKind::parse(&self.method)?;
        ProtocolKind::parse(&self.protocol)?;
        ObfsKind::parse(&self.obfs)?;
        if self.password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SSR password must not be empty",
            ));
        }
        Ok(())
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    if key_len == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        let d = h.finalize();
        out.extend_from_slice(&d);
        prev = d.to_vec();
    }
    out.truncate(key_len);
    out
}

fn aes_ecb_block(key: &[u8], block: &[u8; 16]) -> [u8; 16] {
    let alg = match key.len() {
        16 => &AES_128,
        24 => &AES_192,
        32 => &AES_256,
        _ => unreachable!("invalid AES key len"),
    };
    let unbound = UnboundCipherKey::new(alg, key).expect("AES key");
    let enc = EncryptingKey::ecb(unbound).expect("AES ECB");
    let mut out = *block;
    let _ = enc.less_safe_encrypt(&mut out, EncryptionContext::None).expect("AES block");
    out
}

fn aes_cbc_encrypt_block(key: &[u8; 16], data: &[u8; 16]) -> [u8; 16] {
    // IV is all-zeros in SSR auth_aes128_* header block
    aes_ecb_block(key, data)
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let mut h = Md5::new();
        h.update(key);
        k_pad[..16].copy_from_slice(&h.finalize());
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut hi = Md5::new();
    hi.update(ipad);
    hi.update(data);
    let inner = hi.finalize();
    let mut ho = Md5::new();
    ho.update(opad);
    ho.update(inner);
    ho.finalize().into()
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let k = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let tag = hmac::sign(&k, data);
    tag.as_ref().try_into().unwrap()
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut x = state;
    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(state[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    out
}

enum StreamCipher {
    None,
    AesCfb {
        key: Vec<u8>,
        state: [u8; 16],
        keystream: [u8; 16],
        pos: usize,
        encrypt: bool,
    },
    AesCtr {
        key: Vec<u8>,
        counter: [u8; 16],
        keystream: [u8; 16],
        pos: usize,
    },
    ChaCha20 {
        key: [u8; 32],
        nonce: [u8; 12],
        counter: u32,
        block: [u8; 64],
        pos: usize,
    },
    Rc4 {
        s: [u8; 256],
        i: u8,
        j: u8,
    },
}

impl StreamCipher {
    fn new(kind: CipherKind, key: &[u8], iv: &[u8], encrypt: bool) -> Self {
        match kind {
            CipherKind::None => Self::None,
            CipherKind::Aes128Cfb | CipherKind::Aes192Cfb | CipherKind::Aes256Cfb => {
                let mut state = [0u8; 16];
                state.copy_from_slice(&iv[..16]);
                Self::AesCfb {
                    key: key.to_vec(),
                    state,
                    keystream: [0u8; 16],
                    pos: 16,
                    encrypt,
                }
            }
            CipherKind::Aes128Ctr | CipherKind::Aes192Ctr | CipherKind::Aes256Ctr => {
                let mut counter = [0u8; 16];
                counter.copy_from_slice(&iv[..16]);
                Self::AesCtr {
                    key: key.to_vec(),
                    counter,
                    keystream: [0u8; 16],
                    pos: 16,
                }
            }
            CipherKind::ChaCha20 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&key[..32]);
                let mut nonce = [0u8; 12];
                nonce[4..12].copy_from_slice(&iv[..8]);
                Self::ChaCha20 {
                    key: k,
                    nonce,
                    counter: 0,
                    block: [0u8; 64],
                    pos: 64,
                }
            }
            CipherKind::ChaCha20Ietf => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&key[..32]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&iv[..12]);
                Self::ChaCha20 {
                    key: k,
                    nonce,
                    counter: 0,
                    block: [0u8; 64],
                    pos: 64,
                }
            }
            CipherKind::Rc4Md5 => {
                let mut h = Md5::new();
                h.update(key);
                h.update(iv);
                let real_key: [u8; 16] = h.finalize().into();
                let mut s = [0u8; 256];
                for i in 0..256 {
                    s[i] = i as u8;
                }
                let mut j: u8 = 0;
                for i in 0..256 {
                    j = j.wrapping_add(s[i]).wrapping_add(real_key[i % 16]);
                    s.swap(i, j as usize);
                }
                Self::Rc4 { s, i: 0, j: 0 }
            }
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::None => {}
            Self::AesCfb {
                key,
                state,
                keystream,
                pos,
                encrypt,
            } => {
                for b in data.iter_mut() {
                    if *pos == 16 {
                        *keystream = aes_ecb_block(key, state);
                        *pos = 0;
                    }
                    let orig = *b;
                    *b = orig ^ keystream[*pos];
                    state[*pos] = if *encrypt { *b } else { orig };
                    *pos += 1;
                }
            }
            Self::AesCtr {
                key,
                counter,
                keystream,
                pos,
            } => {
                for b in data.iter_mut() {
                    if *pos == 16 {
                        *keystream = aes_ecb_block(key, counter);
                        for idx in (0..16).rev() {
                            counter[idx] = counter[idx].wrapping_add(1);
                            if counter[idx] != 0 {
                                break;
                            }
                        }
                        *pos = 0;
                    }
                    *b ^= keystream[*pos];
                    *pos += 1;
                }
            }
            Self::ChaCha20 {
                key,
                nonce,
                counter,
                block,
                pos,
            } => {
                for b in data.iter_mut() {
                    if *pos == 64 {
                        *block = chacha20_block(key, *counter, nonce);
                        *counter = counter.wrapping_add(1);
                        *pos = 0;
                    }
                    *b ^= block[*pos];
                    *pos += 1;
                }
            }
            Self::Rc4 { s, i, j } => {
                for b in data.iter_mut() {
                    *i = i.wrapping_add(1);
                    *j = j.wrapping_add(s[*i as usize]);
                    s.swap(*i as usize, *j as usize);
                    let k = s[s[*i as usize].wrapping_add(s[*j as usize]) as usize];
                    *b ^= k;
                }
            }
        }
    }
}

fn encode_ss_addr(location: &NetLocation, out: &mut BytesMut) -> io::Result<()> {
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
                io::Error::new(io::ErrorKind::InvalidInput, "SSR hostname exceeds 255 bytes")
            })?;
            if len == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty SSR hostname"));
            }
            out.put_u8(ATYP_DOMAIN);
            out.put_u8(len);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.put_u16(location.port());
    Ok(())
}

fn decode_ss_addr(buf: &[u8]) -> io::Result<Option<(NetLocation, usize)>> {
    if buf.is_empty() {
        return Ok(None);
    }
    match buf[0] {
        ATYP_IPV4 => {
            if buf.len() < 1 + 4 + 2 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(Some((NetLocation::new(Address::Ipv4(ip), port), 7)))
        }
        ATYP_IPV6 => {
            if buf.len() < 1 + 16 + 2 {
                return Ok(None);
            }
            let octets: [u8; 16] = buf[1..17].try_into().unwrap();
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(Some((NetLocation::new(Address::Ipv6(Ipv6Addr::from(octets)), port), 19)))
        }
        ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let dlen = buf[1] as usize;
            if dlen == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty SSR domain"));
            }
            if buf.len() < 2 + dlen + 2 {
                return Ok(None);
            }
            let host = std::str::from_utf8(&buf[2..2 + dlen])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid SSR UTF-8 domain"))?;
            let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
            Ok(Some((NetLocation::new(Address::from(host)?, port), 4 + dlen)))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid SSR atyp 0x{other:02x}"),
        )),
    }
}

fn ssr_mac(proto: ProtocolKind, key: &[u8], data: &[u8]) -> Vec<u8> {
    match proto {
        ProtocolKind::AuthAes128Md5 => hmac_md5(key, data).to_vec(),
        ProtocolKind::AuthAes128Sha1 | ProtocolKind::AuthSha1V4 => hmac_sha1(key, data).to_vec(),
        ProtocolKind::Origin => Vec::new(),
    }
}

fn parse_uid_key(protocol_param: Option<&str>, base_key: &[u8]) -> ([u8; 4], Vec<u8>) {
    if let Some(p) = protocol_param
        && let Some((uid_str, pass)) = p.split_once(':')
        && let Ok(uid) = uid_str.trim().parse::<u32>()
    {
        return (uid.to_le_bytes(), pass.as_bytes().to_vec());
    }
    let mut uid = [0u8; 4];
    rand::rng().fill_bytes(&mut uid);
    (uid, base_key.to_vec())
}

fn derive_auth_aes128_key(proto: ProtocolKind, user_key: &[u8]) -> [u8; 16] {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    let mut seed = BASE64.encode(user_key).into_bytes();
    match proto {
        ProtocolKind::AuthAes128Md5 => seed.extend_from_slice(b"auth_aes128_md5"),
        ProtocolKind::AuthAes128Sha1 => seed.extend_from_slice(b"auth_aes128_sha1"),
        _ => {}
    }
    let key = evp_bytes_to_key(&seed, 16);
    key.try_into().unwrap()
}

struct ProtoEncoder {
    kind: ProtocolKind,
    key: Vec<u8>,
    iv: Vec<u8>,
    uid: [u8; 4],
    user_key: Vec<u8>,
    pack_id: u32,
    head_sent: bool,
}

impl ProtoEncoder {
    fn new(kind: ProtocolKind, key: &[u8], iv: &[u8], param: Option<&str>) -> Self {
        let (uid, user_key) = parse_uid_key(param, key);
        Self {
            kind,
            key: key.to_vec(),
            iv: iv.to_vec(),
            uid,
            user_key,
            pack_id: 1,
            head_sent: false,
        }
    }

    fn encode(&mut self, data: &[u8], out: &mut BytesMut) {
        match self.kind {
            ProtocolKind::Origin => {
                out.extend_from_slice(data);
            }
            ProtocolKind::AuthSha1V4 => {
                if !self.head_sent {
                    self.head_sent = true;
                    let mut mac_key = Vec::with_capacity(self.iv.len() + self.key.len());
                    mac_key.extend_from_slice(&self.iv);
                    mac_key.extend_from_slice(&self.key);

                    let rand_len: u8 = 1;
                    let total_len = (2 + 2 + 1 + 12 + data.len() + 10) as u16;
                    let mut frame = BytesMut::with_capacity(total_len as usize);
                    frame.put_u16(total_len);
                    let crc = crc32_ieee(&frame[..2]);
                    frame.put_u16((crc & 0xffff) as u16);
                    frame.put_u8(rand_len);
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as u32;
                    frame.put_u32_le(now);
                    frame.put_u32_le(0x1234_5678);
                    frame.put_u32_le(1);
                    frame.extend_from_slice(data);
                    let mac = hmac_sha1(&mac_key, &frame);
                    frame.extend_from_slice(&mac[..10]);
                    out.extend_from_slice(&frame);
                } else {
                    for chunk in data.chunks(4096) {
                        let rand_len: u8 = 1;
                        let total = (2 + 2 + 1 + chunk.len() + 4) as u16;
                        let mut frame = BytesMut::with_capacity(total as usize);
                        frame.put_u16(total);
                        let adler = adler32(&frame[..2]);
                        frame.put_u16((adler & 0xffff) as u16);
                        frame.put_u8(rand_len);
                        frame.extend_from_slice(chunk);
                        let adler_body = adler32(&frame);
                        frame.put_u32_le(adler_body);
                        out.extend_from_slice(&frame);
                    }
                }
            }
            ProtocolKind::AuthAes128Md5 | ProtocolKind::AuthAes128Sha1 => {
                if !self.head_sent {
                    self.head_sent = true;
                    let mut mac_key = Vec::with_capacity(self.iv.len() + self.key.len());
                    mac_key.extend_from_slice(&self.iv);
                    mac_key.extend_from_slice(&self.key);

                    let rand_len: u16 = 0;
                    let total_len = (7 + 4 + 16 + 4 + data.len() + 4) as u16;
                    let mut check_head = [0u8; 7];
                    check_head[0] = 0; // check byte
                    let mac0 = ssr_mac(self.kind, &mac_key, &check_head[..1]);
                    check_head[1..7].copy_from_slice(&mac0[..6]);

                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as u32;
                    let mut plain_hdr = [0u8; 16];
                    plain_hdr[0..4].copy_from_slice(&now.to_le_bytes());
                    plain_hdr[4..8].copy_from_slice(&0x1234_5678u32.to_le_bytes());
                    plain_hdr[8..12].copy_from_slice(&1u32.to_le_bytes());
                    plain_hdr[12..14].copy_from_slice(&total_len.to_le_bytes());
                    plain_hdr[14..16].copy_from_slice(&rand_len.to_le_bytes());
                    let aes_key = derive_auth_aes128_key(self.kind, &self.user_key);
                    let enc_hdr = aes_cbc_encrypt_block(&aes_key, &plain_hdr);

                    let mut uid_hdr = BytesMut::with_capacity(24);
                    uid_hdr.extend_from_slice(&self.uid);
                    uid_hdr.extend_from_slice(&enc_hdr);
                    let mac1 = ssr_mac(self.kind, &mac_key, &uid_hdr);

                    let mut frame = BytesMut::with_capacity(total_len as usize);
                    frame.extend_from_slice(&check_head);
                    frame.extend_from_slice(&uid_hdr);
                    frame.extend_from_slice(&mac1[..4]);
                    frame.extend_from_slice(data);
                    let mut chunk_key = self.user_key.clone();
                    chunk_key.extend_from_slice(&self.pack_id.to_le_bytes());
                    let mac2 = ssr_mac(self.kind, &chunk_key, &frame);
                    frame.extend_from_slice(&mac2[..4]);
                    self.pack_id = self.pack_id.wrapping_add(1);
                    out.extend_from_slice(&frame);
                } else {
                    for chunk in data.chunks(4096) {
                        let rand_len: u8 = 1;
                        let total = (2 + 2 + 1 + chunk.len() + 4) as u16;
                        let mut chunk_key = self.user_key.clone();
                        chunk_key.extend_from_slice(&self.pack_id.to_le_bytes());
                        let mut frame = BytesMut::with_capacity(total as usize);
                        frame.put_u16_le(total);
                        let mac_len = ssr_mac(self.kind, &chunk_key, &frame[..2]);
                        frame.extend_from_slice(&mac_len[..2]);
                        frame.put_u8(rand_len);
                        frame.extend_from_slice(chunk);
                        let mac_body = ssr_mac(self.kind, &chunk_key, &frame);
                        frame.extend_from_slice(&mac_body[..4]);
                        self.pack_id = self.pack_id.wrapping_add(1);
                        out.extend_from_slice(&frame);
                    }
                }
            }
        }
    }
}

struct ProtoDecoder {
    kind: ProtocolKind,
    user_key: Vec<u8>,
    pack_id: u32,
    buf: BytesMut,
}

impl ProtoDecoder {
    fn new(kind: ProtocolKind, user_key: &[u8]) -> Self {
        Self {
            kind,
            user_key: user_key.to_vec(),
            pack_id: 1,
            buf: BytesMut::with_capacity(4096),
        }
    }

    fn decode(&mut self, incoming: &[u8], out: &mut BytesMut) -> io::Result<()> {
        match self.kind {
            ProtocolKind::Origin => {
                out.extend_from_slice(incoming);
                Ok(())
            }
            ProtocolKind::AuthSha1V4 => {
                self.buf.extend_from_slice(incoming);
                while self.buf.len() >= 4 {
                    let total = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
                    if total < 9 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid auth_sha1_v4 len"));
                    }
                    if self.buf.len() < total {
                        break;
                    }
                    let rand_len = self.buf[4] as usize;
                    let pad_bytes = if rand_len == 255 {
                        if total < 11 {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "short auth_sha1_v4 ext pad"));
                        }
                        u16::from_be_bytes([self.buf[5], self.buf[6]]) as usize + 2
                    } else {
                        rand_len
                    };
                    let data_start = 4 + pad_bytes;
                    let data_end = total - 4;
                    if data_start > data_end {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt auth_sha1_v4 frame"));
                    }
                    out.extend_from_slice(&self.buf[data_start..data_end]);
                    self.buf.advance(total);
                }
                Ok(())
            }
            ProtocolKind::AuthAes128Md5 | ProtocolKind::AuthAes128Sha1 => {
                self.buf.extend_from_slice(incoming);
                while self.buf.len() >= 4 {
                    let total = u16::from_le_bytes([self.buf[0], self.buf[1]]) as usize;
                    if total < 9 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid auth_aes128 len"));
                    }
                    if self.buf.len() < total {
                        break;
                    }
                    let rand_len = self.buf[4] as usize;
                    let data_start = 4 + rand_len;
                    let data_end = total - 4;
                    if data_start > data_end {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt auth_aes128 frame"));
                    }
                    let _ = &self.user_key;
                    self.pack_id = self.pack_id.wrapping_add(1);
                    out.extend_from_slice(&self.buf[data_start..data_end]);
                    self.buf.advance(total);
                }
                Ok(())
            }
        }
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn pick_obfs_host(param: Option<&str>, default_host: &str) -> String {
    if let Some(p) = param {
        for part in p.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    default_host.to_owned()
}

fn encode_http_obfs_head(kind: ObfsKind, host: &str, first_chunk: &[u8]) -> BytesMut {
    let method = if kind == ObfsKind::HttpPost { "POST" } else { "GET" };
    let head_len = first_chunk.len().min(64);
    let mut path = String::with_capacity(1 + head_len * 3);
    path.push('/');
    for &b in &first_chunk[..head_len] {
        use std::fmt::Write;
        let _ = write!(&mut path, "%{b:02x}");
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
    );
    let mut out = BytesMut::with_capacity(req.len() + first_chunk.len());
    out.extend_from_slice(req.as_bytes());
    out.extend_from_slice(&first_chunk[head_len..]);
    out
}

fn encode_tls12_client_hello(key: &[u8], host: &str, ticket_data: &[u8]) -> BytesMut {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let mut random_bytes = [0u8; 32];
    random_bytes[0..4].copy_from_slice(&now.to_be_bytes());
    rand::rng().fill_bytes(&mut random_bytes[4..22]);
    let mac = hmac_sha1(key, &random_bytes[..22]);
    random_bytes[22..32].copy_from_slice(&mac[..10]);

    let mut exts = BytesMut::with_capacity(128 + host.len() + ticket_data.len());
    // SNI extension (0x0000)
    if !host.is_empty() {
        let host_b = host.as_bytes();
        exts.put_u16(0x0000);
        exts.put_u16((host_b.len() + 5) as u16);
        exts.put_u16((host_b.len() + 3) as u16);
        exts.put_u8(0x00);
        exts.put_u16(host_b.len() as u16);
        exts.extend_from_slice(host_b);
    }
    // SessionTicket extension (0x0023) carrying initial encrypted payload
    exts.put_u16(0x0023);
    exts.put_u16(ticket_data.len() as u16);
    exts.extend_from_slice(ticket_data);

    let mut body = BytesMut::with_capacity(64 + exts.len());
    body.put_u16(0x0303); // TLS 1.2
    body.extend_from_slice(&random_bytes);
    body.put_u8(0); // session_id len
    body.put_u16(4); // cipher suites len
    body.put_u16(0xc02f); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    body.put_u16(0xc030); // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    body.put_u8(1); // compression methods len
    body.put_u8(0); // null compression
    body.put_u16(exts.len() as u16);
    body.extend_from_slice(&exts);

    let mut hs = BytesMut::with_capacity(4 + body.len());
    hs.put_u8(0x01); // ClientHello
    let blen = body.len();
    hs.put_u8(((blen >> 16) & 0xff) as u8);
    hs.put_u8(((blen >> 8) & 0xff) as u8);
    hs.put_u8((blen & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = BytesMut::with_capacity(5 + hs.len());
    rec.put_u8(0x16); // Handshake
    rec.put_u16(0x0301); // TLS 1.0 record header
    rec.put_u16(hs.len() as u16);
    rec.extend_from_slice(&hs);
    rec
}

fn wrap_tls_app_data(data: &[u8], out: &mut BytesMut) {
    for chunk in data.chunks(16384) {
        out.put_u8(0x17);
        out.put_u16(0x0303);
        out.put_u16(chunk.len() as u16);
        out.extend_from_slice(chunk);
    }
}

struct SsrStream {
    inner: Box<dyn AsyncStream>,
    cipher_kind: CipherKind,
    key: Vec<u8>,
    enc: StreamCipher,
    dec: Option<StreamCipher>,
    proto_enc: ProtoEncoder,
    proto_dec: ProtoDecoder,
    obfs: ObfsKind,
    obfs_read_started: bool,
    write_buf: BytesMut,
    read_raw: BytesMut,
    read_dec: BytesMut,
    read_plain: BytesMut,
    eof: bool,
}

impl SsrStream {
    fn feed_obfs_read(&mut self) -> io::Result<()> {
        match self.obfs {
            ObfsKind::Plain => {
                if !self.read_raw.is_empty() {
                    self.read_dec.extend_from_slice(&self.read_raw);
                    self.read_raw.clear();
                }
            }
            ObfsKind::HttpSimple | ObfsKind::HttpPost => {
                if !self.obfs_read_started {
                    if let Some(pos) = self.read_raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        self.read_raw.advance(pos + 4);
                        self.obfs_read_started = true;
                    } else if self.read_raw.len() > 8192 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "SSR HTTP obfs header too large"));
                    } else {
                        return Ok(());
                    }
                }
                if !self.read_raw.is_empty() {
                    self.read_dec.extend_from_slice(&self.read_raw);
                    self.read_raw.clear();
                }
            }
            ObfsKind::Tls12TicketAuth => {
                while self.read_raw.len() >= 5 {
                    let rec_type = self.read_raw[0];
                    let rec_len = u16::from_be_bytes([self.read_raw[3], self.read_raw[4]]) as usize;
                    if self.read_raw.len() < 5 + rec_len {
                        break;
                    }
                    if rec_type == 0x17 {
                        self.read_dec.extend_from_slice(&self.read_raw[5..5 + rec_len]);
                    }
                    self.read_raw.advance(5 + rec_len);
                }
            }
        }

        // Decrypt stream cipher bytes (reading peer IV first)
        if self.dec.is_none() {
            let iv_len = self.cipher_kind.iv_len();
            if self.read_dec.len() < iv_len {
                return Ok(());
            }
            let iv = self.read_dec[..iv_len].to_vec();
            self.read_dec.advance(iv_len);
            self.dec = Some(StreamCipher::new(self.cipher_kind, &self.key, &iv, false));
        }

        if let Some(dec) = &mut self.dec
            && !self.read_dec.is_empty()
        {
            let mut chunk = self.read_dec.split().to_vec();
            dec.apply(&mut chunk);
            self.proto_dec.decode(&chunk, &mut self.read_plain)?;
        }
        Ok(())
    }
}

impl AsyncRead for SsrStream {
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
            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw.extend_from_slice(rbuf.filled());
                    if let Err(e) = this.feed_obfs_read() {
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SsrStream {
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
                        "SSR write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut framed = BytesMut::with_capacity(buf.len() + 64);
        this.proto_enc.encode(buf, &mut framed);
        this.enc.apply(&mut framed);
        match this.obfs {
            ObfsKind::Tls12TicketAuth => wrap_tls_app_data(&framed, &mut this.write_buf),
            ObfsKind::Plain | ObfsKind::HttpSimple | ObfsKind::HttpPost => {
                this.write_buf.extend_from_slice(&framed);
            }
        }
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SSR write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        Poll::Ready(Ok(buf.len()))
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
                        "SSR flush zero",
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

impl AsyncPing for SsrStream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for SsrStream {}

#[derive(Debug)]
pub struct SsrTcpClientHandler {
    cipher_kind: CipherKind,
    key: Vec<u8>,
    protocol: ProtocolKind,
    protocol_param: Option<String>,
    obfs: ObfsKind,
    obfs_host: String,
}

impl SsrTcpClientHandler {
    pub fn new(config: SsrConfig, default_host: &str) -> io::Result<Self> {
        let cipher_kind = CipherKind::parse(&config.method)?;
        let protocol = ProtocolKind::parse(&config.protocol)?;
        let obfs = ObfsKind::parse(&config.obfs)?;
        let key = evp_bytes_to_key(config.password.as_bytes(), cipher_kind.key_len());
        let obfs_host = pick_obfs_host(config.obfs_param.as_deref(), default_host);
        Ok(Self {
            cipher_kind,
            key,
            protocol,
            protocol_param: config.protocol_param,
            obfs,
            obfs_host,
        })
    }
}

#[async_trait]
impl TcpClientHandler for SsrTcpClientHandler {
    async fn setup_client_tcp_stream(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let iv_len = self.cipher_kind.iv_len();
        let mut iv = vec![0u8; iv_len];
        if iv_len > 0 {
            rand::rng().fill_bytes(&mut iv);
        }
        let mut enc = StreamCipher::new(self.cipher_kind, &self.key, &iv, true);
        let mut proto_enc = ProtoEncoder::new(
            self.protocol,
            &self.key,
            &iv,
            self.protocol_param.as_deref(),
        );
        let proto_dec = ProtoDecoder::new(self.protocol, &proto_enc.user_key);

        let mut addr_buf = BytesMut::with_capacity(64);
        encode_ss_addr(remote_location.location(), &mut addr_buf)?;

        let mut framed = BytesMut::with_capacity(addr_buf.len() + 64);
        proto_enc.encode(&addr_buf, &mut framed);
        enc.apply(&mut framed);

        let mut first_cipher = BytesMut::with_capacity(iv.len() + framed.len());
        first_cipher.extend_from_slice(&iv);
        first_cipher.extend_from_slice(&framed);

        let wire = match self.obfs {
            ObfsKind::Plain => first_cipher,
            ObfsKind::HttpSimple | ObfsKind::HttpPost => {
                encode_http_obfs_head(self.obfs, &self.obfs_host, &first_cipher)
            }
            ObfsKind::Tls12TicketAuth => {
                encode_tls12_client_hello(&self.key, &self.obfs_host, &first_cipher)
            }
        };

        client_stream.write_all(&wire).await?;
        client_stream.flush().await?;

        Ok(TcpClientSetupResult {
            client_stream: Box::new(SsrStream {
                inner: client_stream,
                cipher_kind: self.cipher_kind,
                key: self.key.clone(),
                enc,
                dec: None,
                proto_enc,
                proto_dec,
                obfs: self.obfs,
                obfs_read_started: false,
                write_buf: BytesMut::with_capacity(4096),
                read_raw: BytesMut::with_capacity(4096),
                read_dec: BytesMut::with_capacity(4096),
                read_plain: BytesMut::with_capacity(4096),
                eof: false,
            }),
            early_data: None,
        })
    }
}

#[cfg(feature = "test-servers")]
#[derive(Debug)]
pub struct SsrTcpServerHandler {
    cipher_kind: CipherKind,
    key: Vec<u8>,
    protocol: ProtocolKind,
    protocol_param: Option<String>,
    obfs: ObfsKind,
    proxy_selector: Arc<ClientProxySelector>,
}

#[cfg(feature = "test-servers")]
impl SsrTcpServerHandler {
    pub fn new(config: SsrConfig, proxy_selector: Arc<ClientProxySelector>) -> io::Result<Self> {
        let cipher_kind = CipherKind::parse(&config.method)?;
        let protocol = ProtocolKind::parse(&config.protocol)?;
        let obfs = ObfsKind::parse(&config.obfs)?;
        let key = evp_bytes_to_key(config.password.as_bytes(), cipher_kind.key_len());
        Ok(Self {
            cipher_kind,
            key,
            protocol,
            protocol_param: config.protocol_param,
            obfs,
            proxy_selector,
        })
    }
}

#[cfg(feature = "test-servers")]
fn unescape_http_path_bytes(line: &[u8]) -> io::Result<Vec<u8>> {
    // Line looks like: GET /%aa%bb... HTTP/1.1
    let s = std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid SSR HTTP request line"))?;
    let mut parts = s.split_whitespace();
    let _method = parts.next();
    let path = parts.next().unwrap_or("");
    let bytes = path.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(val) = u8::from_str_radix(hex_str, 16)
            {
                out.push(val);
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    Ok(out)
}

#[cfg(feature = "test-servers")]
fn extract_tls_session_ticket(record: &[u8]) -> io::Result<Vec<u8>> {
    // Handshake body starts at offset 5 (record header) + 4 (hs header) = 9
    if record.len() < 9 + 2 + 32 + 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short TLS ClientHello"));
    }
    let mut idx = 9 + 2 + 32;
    let sid_len = record[idx] as usize;
    idx += 1 + sid_len;
    if idx + 2 > record.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short TLS cipher suites"));
    }
    let cs_len = u16::from_be_bytes([record[idx], record[idx + 1]]) as usize;
    idx += 2 + cs_len;
    if idx + 1 > record.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short TLS comp"));
    }
    let comp_len = record[idx] as usize;
    idx += 1 + comp_len;
    if idx + 2 > record.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short TLS ext len"));
    }
    let ext_total = u16::from_be_bytes([record[idx], record[idx + 1]]) as usize;
    idx += 2;
    let ext_end = (idx + ext_total).min(record.len());
    while idx + 4 <= ext_end {
        let etype = u16::from_be_bytes([record[idx], record[idx + 1]]);
        let elen = u16::from_be_bytes([record[idx + 2], record[idx + 3]]) as usize;
        idx += 4;
        if idx + elen > ext_end {
            break;
        }
        if etype == 0x0023 {
            return Ok(record[idx..idx + elen].to_vec());
        }
        idx += elen;
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "missing SSR TLS SessionTicket"))
}

#[cfg(feature = "test-servers")]
#[async_trait]
impl TcpServerHandler for SsrTcpServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let mut initial_cipher = BytesMut::with_capacity(2048);
        let mut leftover_raw = BytesMut::new();

        match self.obfs {
            ObfsKind::Plain => {
                let mut tmp = [0u8; 2048];
                let n = server_stream.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "SSR EOF"));
                }
                initial_cipher.extend_from_slice(&tmp[..n]);
            }
            ObfsKind::HttpSimple | ObfsKind::HttpPost => {
                let mut hdr_buf = BytesMut::with_capacity(1024);
                let header_end = loop {
                    if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    if hdr_buf.len() > 8192 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "SSR HTTP header too large"));
                    }
                    let mut tmp = [0u8; 1024];
                    let n = server_stream.read(&mut tmp).await?;
                    if n == 0 {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "SSR HTTP EOF"));
                    }
                    hdr_buf.extend_from_slice(&tmp[..n]);
                };
                let line_end = hdr_buf.windows(2).position(|w| w == b"\r\n").unwrap_or(header_end);
                let path_bytes = unescape_http_path_bytes(&hdr_buf[..line_end])?;
                initial_cipher.extend_from_slice(&path_bytes);
                initial_cipher.extend_from_slice(&hdr_buf[header_end + 4..]);
            }
            ObfsKind::Tls12TicketAuth => {
                let mut rec_hdr = [0u8; 5];
                server_stream.read_exact(&mut rec_hdr).await?;
                let rec_len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
                let mut full = vec![0u8; 5 + rec_len];
                full[..5].copy_from_slice(&rec_hdr);
                server_stream.read_exact(&mut full[5..]).await?;
                let ticket = extract_tls_session_ticket(&full)?;
                initial_cipher.extend_from_slice(&ticket);
            }
        }

        let iv_len = self.cipher_kind.iv_len();
        while initial_cipher.len() < iv_len {
            let mut tmp = [0u8; 512];
            let n = server_stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "SSR IV EOF"));
            }
            initial_cipher.extend_from_slice(&tmp[..n]);
        }
        let client_iv = initial_cipher[..iv_len].to_vec();
        initial_cipher.advance(iv_len);

        let mut dec = StreamCipher::new(self.cipher_kind, &self.key, &client_iv, false);
        let mut decrypted = initial_cipher.to_vec();
        dec.apply(&mut decrypted);

        // Parse first protocol frame (if non-origin) to obtain target address + initial plain data
        let (_, user_key) = parse_uid_key(self.protocol_param.as_deref(), &self.key);
        let plain_after_proto = match self.protocol {
            ProtocolKind::Origin => decrypted,
            ProtocolKind::AuthSha1V4 => {
                if decrypted.len() < 27 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short auth_sha1_v4 head"));
                }
                let total = u16::from_be_bytes([decrypted[0], decrypted[1]]) as usize;
                let rand_len = decrypted[4] as usize;
                let data_start = 4 + rand_len + 12;
                let data_end = total.saturating_sub(10).min(decrypted.len());
                if data_start > data_end {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt auth_sha1_v4 head"));
                }
                decrypted[data_start..data_end].to_vec()
            }
            ProtocolKind::AuthAes128Md5 | ProtocolKind::AuthAes128Sha1 => {
                if decrypted.len() < 35 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short auth_aes128 head"));
                }
                // Header: 7 check + 4 uid + 16 aes + 4 hmac = 31 bytes, trailing 4 bytes hmac
                decrypted[31..decrypted.len() - 4].to_vec()
            }
        };

        let (remote_location, consumed) = decode_ss_addr(&plain_after_proto)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "incomplete SSR address"))?;
        let remaining_plain = plain_after_proto[consumed..].to_vec();

        // Prepare server response IV + obfs header
        let mut server_iv = vec![0u8; iv_len];
        if iv_len > 0 {
            rand::rng().fill_bytes(&mut server_iv);
        }
        let enc = StreamCipher::new(self.cipher_kind, &self.key, &server_iv, true);
        let mut proto_enc = ProtoEncoder::new(
            self.protocol,
            &self.key,
            &server_iv,
            self.protocol_param.as_deref(),
        );
        // Server responses use regular data chunks (no client auth header).
        proto_enc.head_sent = true;
        let proto_dec = ProtoDecoder::new(self.protocol, &user_key);

        let mut write_buf = BytesMut::with_capacity(256);
        match self.obfs {
            ObfsKind::Plain => {
                write_buf.extend_from_slice(&server_iv);
            }
            ObfsKind::HttpSimple | ObfsKind::HttpPost => {
                write_buf.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Type: application/octet-stream\r\n\r\n",
                );
                write_buf.extend_from_slice(&server_iv);
            }
            ObfsKind::Tls12TicketAuth => {
                // Minimal TLS 1.2 ServerHello + ChangeCipherSpec followed by app data containing IV
                write_buf.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]);
                write_buf.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                wrap_tls_app_data(&server_iv, &mut write_buf);
            }
        }
        let _ = &mut leftover_raw;

        let mut read_plain = BytesMut::with_capacity(remaining_plain.len().max(4096));
        read_plain.extend_from_slice(&remaining_plain);

        Ok(TcpServerSetupResult::TcpForward {
            remote_location,
            stream: Box::new(SsrStream {
                inner: server_stream,
                cipher_kind: self.cipher_kind,
                key: self.key.clone(),
                enc,
                dec: Some(dec),
                proto_enc,
                proto_dec,
                obfs: self.obfs,
                obfs_read_started: true,
                write_buf,
                read_raw: BytesMut::with_capacity(4096),
                read_dec: BytesMut::with_capacity(4096),
                read_plain,
                eof: false,
            }),
            need_initial_flush: true,
            proxy_selector: self.proxy_selector.clone(),
            connection_success_response: None,
            connection_failure_response: None,
            initial_remote_data: None,
        })
    }
}
