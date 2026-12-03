#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::prepend_stream::PrependStream;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};

const RELAY_VERSION_1: u8 = 0x01;
const CMD_CONNECT: u8 = 0x01;
const STATUS_OK: u8 = 0x00;
const STATUS_UNAUTHORIZED: u8 = 0x02;
const STATUS_BAD_REQUEST: u8 = 0x01;
const STATUS_NETWORK_UNREACHABLE: u8 = 0x06;

const FEATURE_USER_AUTH: u8 = 0x01;
const FEATURE_ADDR: u8 = 0x02;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl RelayConfig {
    pub fn validate(&self) -> io::Result<()> {
        if let Some(u) = &self.username {
            if u.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "GOST Relay username exceeds 255 bytes",
                ));
            }
        }
        if let Some(p) = &self.password {
            if p.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "GOST Relay password exceeds 255 bytes",
                ));
            }
        }
        Ok(())
    }
}

fn encode_addr_feature(location: &NetLocation, out: &mut BytesMut) -> io::Result<()> {
    let mut body = BytesMut::with_capacity(32);
    match location.address() {
        Address::Ipv4(ip) => {
            body.put_u8(ATYP_IPV4);
            body.extend_from_slice(&ip.octets());
        }
        Address::Ipv6(ip) => {
            body.put_u8(ATYP_IPV6);
            body.extend_from_slice(&ip.octets());
        }
        Address::Hostname(host) => {
            let len: u8 = host.len().try_into().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "GOST Relay hostname exceeds 255 bytes",
                )
            })?;
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "GOST Relay empty hostname",
                ));
            }
            body.put_u8(ATYP_DOMAIN);
            body.put_u8(len);
            body.extend_from_slice(host.as_bytes());
        }
    }
    body.put_u16(location.port());
    out.put_u8(FEATURE_ADDR);
    out.put_u16(body.len() as u16);
    out.extend_from_slice(&body);
    Ok(())
}

fn decode_addr_feature(data: &[u8]) -> io::Result<NetLocation> {
    if data.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated GOST Relay address feature",
        ));
    }
    let atyp = data[0];
    let (addr, rest) = match atyp {
        ATYP_IPV4 => {
            if data.len() != 1 + 4 + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid GOST Relay IPv4 address length",
                ));
            }
            let ip = Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            (Address::Ipv4(ip), &data[5..])
        }
        ATYP_IPV6 => {
            if data.len() != 1 + 16 + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid GOST Relay IPv6 address length",
                ));
            }
            let octets: [u8; 16] = data[1..17].try_into().unwrap();
            (Address::Ipv6(Ipv6Addr::from(octets)), &data[17..])
        }
        ATYP_DOMAIN => {
            let len = data[1] as usize;
            if len == 0 || data.len() != 2 + len + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid GOST Relay domain address length",
                ));
            }
            let host = std::str::from_utf8(&data[2..2 + len]).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in GOST Relay host")
            })?;
            (Address::from(host)?, &data[2 + len..])
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported GOST Relay address type",
            ));
        }
    };
    let port = u16::from_be_bytes([rest[0], rest[1]]);
    Ok(NetLocation::new(addr, port))
}

#[derive(Debug)]
pub struct RelayTcpClientHandler {
    username: Option<String>,
    password: Option<String>,
}

impl RelayTcpClientHandler {
    pub fn new(username: Option<String>, password: Option<String>) -> Self {
        Self { username, password }
    }
}

#[async_trait]
impl TcpClientHandler for RelayTcpClientHandler {
    async fn setup_client_tcp_stream(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let mut features = BytesMut::with_capacity(64);
        if self.username.is_some() || self.password.is_some() {
            let user = self.username.as_deref().unwrap_or("").as_bytes();
            let pass = self.password.as_deref().unwrap_or("").as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "GOST Relay credentials exceed 255 bytes",
                ));
            }
            features.put_u8(FEATURE_USER_AUTH);
            features.put_u16((2 + user.len() + pass.len()) as u16);
            features.put_u8(user.len() as u8);
            features.extend_from_slice(user);
            features.put_u8(pass.len() as u8);
            features.extend_from_slice(pass);
        }
        encode_addr_feature(remote_location.location(), &mut features)?;

        let fea_len: u16 = features.len().try_into().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "GOST Relay request too large")
        })?;
        let mut req = BytesMut::with_capacity(4 + features.len());
        req.put_u8(RELAY_VERSION_1);
        req.put_u8(CMD_CONNECT);
        req.put_u16(fea_len);
        req.extend_from_slice(&features);

        client_stream.write_all(&req).await?;
        client_stream.flush().await?;

        let mut header = [0u8; 4];
        client_stream.read_exact(&mut header).await?;
        if header[0] != RELAY_VERSION_1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported GOST Relay response version {}", header[0]),
            ));
        }
        let status = header[1];
        let resp_fea_len = u16::from_be_bytes([header[2], header[3]]) as usize;
        if resp_fea_len > 0 {
            let mut skip = vec![0u8; resp_fea_len];
            client_stream.read_exact(&mut skip).await?;
        }
        if status != STATUS_OK {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("GOST Relay server returned status 0x{status:02x}"),
            ));
        }
        Ok(TcpClientSetupResult {
            client_stream,
            early_data: None,
        })
    }
}

#[cfg(feature = "test-servers")]
#[derive(Debug)]
pub struct RelayTcpServerHandler {
    username: Option<String>,
    password: Option<String>,
    proxy_selector: Arc<ClientProxySelector>,
}

#[cfg(feature = "test-servers")]
impl RelayTcpServerHandler {
    pub fn new(
        username: Option<String>,
        password: Option<String>,
        proxy_selector: Arc<ClientProxySelector>,
    ) -> Self {
        Self {
            username,
            password,
            proxy_selector,
        }
    }
}

#[cfg(feature = "test-servers")]
fn relay_failure_response(_kind: io::ErrorKind) -> Vec<u8> {
    vec![RELAY_VERSION_1, STATUS_NETWORK_UNREACHABLE, 0x00, 0x00]
}

#[cfg(feature = "test-servers")]
#[async_trait]
impl TcpServerHandler for RelayTcpServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let mut header = [0u8; 4];
        server_stream.read_exact(&mut header).await?;
        if header[0] != RELAY_VERSION_1 {
            let _ = server_stream
                .write_all(&[RELAY_VERSION_1, STATUS_BAD_REQUEST, 0x00, 0x00])
                .await;
            let _ = server_stream.flush().await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported GOST Relay version",
            ));
        }
        let cmd = header[1] & 0x0f;
        if cmd != CMD_CONNECT {
            let _ = server_stream
                .write_all(&[RELAY_VERSION_1, STATUS_BAD_REQUEST, 0x00, 0x00])
                .await;
            let _ = server_stream.flush().await;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported GOST Relay command {cmd}"),
            ));
        }
        let fea_len = u16::from_be_bytes([header[2], header[3]]) as usize;
        let mut fea_buf = vec![0u8; fea_len];
        if fea_len > 0 {
            server_stream.read_exact(&mut fea_buf).await?;
        }

        let mut pos = 0usize;
        let mut auth_user: Option<Vec<u8>> = None;
        let mut auth_pass: Option<Vec<u8>> = None;
        let mut target: Option<NetLocation> = None;
        while pos + 3 <= fea_buf.len() {
            let ftype = fea_buf[pos];
            let flen = u16::from_be_bytes([fea_buf[pos + 1], fea_buf[pos + 2]]) as usize;
            pos += 3;
            if pos + flen > fea_buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated GOST Relay feature",
                ));
            }
            let fdata = &fea_buf[pos..pos + flen];
            pos += flen;
            match ftype {
                FEATURE_USER_AUTH => {
                    if fdata.len() < 2 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated GOST Relay auth feature",
                        ));
                    }
                    let ulen = fdata[0] as usize;
                    if 1 + ulen + 1 > fdata.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid GOST Relay username length",
                        ));
                    }
                    let uname = fdata[1..1 + ulen].to_vec();
                    let plen = fdata[1 + ulen] as usize;
                    if 2 + ulen + plen != fdata.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid GOST Relay password length",
                        ));
                    }
                    let passwd = fdata[2 + ulen..].to_vec();
                    auth_user = Some(uname);
                    auth_pass = Some(passwd);
                }
                FEATURE_ADDR => {
                    target = Some(decode_addr_feature(fdata)?);
                }
                _ => {}
            }
        }

        if self.username.is_some() || self.password.is_some() {
            let exp_u = self.username.as_deref().unwrap_or("").as_bytes();
            let exp_p = self.password.as_deref().unwrap_or("").as_bytes();
            let ok = match (&auth_user, &auth_pass) {
                (Some(u), Some(p)) => bool::from(u.ct_eq(exp_u) & p.ct_eq(exp_p)),
                _ => false,
            };
            if !ok {
                let _ = server_stream
                    .write_all(&[RELAY_VERSION_1, STATUS_UNAUTHORIZED, 0x00, 0x00])
                    .await;
                let _ = server_stream.flush().await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "GOST Relay authentication failed",
                ));
            }
        }

        let remote_location = target.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "GOST Relay request missing address")
        })?;
        let stream: Box<dyn AsyncStream> = Box::new(PrependStream::new(server_stream, None));
        Ok(TcpServerSetupResult::TcpForward {
            remote_location,
            stream,
            need_initial_flush: true,
            connection_success_response: Some(Box::new([
                RELAY_VERSION_1,
                STATUS_OK,
                0x00,
                0x00,
            ])),
            connection_failure_response: Some(relay_failure_response),
            initial_remote_data: None,
            proxy_selector: self.proxy_selector.clone(),
        })
    }
}
