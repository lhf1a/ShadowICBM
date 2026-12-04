#![cfg_attr(not(feature = "test-servers"), allow(unused_imports, dead_code))]

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use russh::client::Handle;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKey, decode_secret_key};
use russh::{ChannelStream, client};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::address::{NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncPing, AsyncStream};
use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional_with_sizes;
use crate::resolver::Resolver;
use crate::tcp::carrier_dialer::CarrierDialer;
use crate::tcp::ingress::PreparedTcp;
use crate::tcp::tcp_handler::{
    ClientTransport, TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};
use crate::util::write_all;

const MAX_CACHED_SESSIONS: usize = 16;
const SETUP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshClientConfig {
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,
}

impl std::fmt::Debug for SshClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshClientConfig")
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .field("has_private_key", &self.private_key.is_some())
            .field("has_host_key", &self.host_key.is_some())
            .field("client_version", &self.client_version)
            .finish()
    }
}

impl SshClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.username.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SSH username must not be empty",
            ));
        }
        let has_password = self.password.as_ref().is_some_and(|p| !p.is_empty());
        let has_key = self
            .private_key
            .as_ref()
            .is_some_and(|k| !k.trim().is_empty());
        if !has_password && !has_key {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SSH requires password or private_key",
            ));
        }
        if let Some(pem) = self.private_key.as_deref().filter(|k| !k.trim().is_empty()) {
            let pass = self
                .private_key_passphrase
                .as_deref()
                .filter(|p| !p.is_empty());
            decode_secret_key(pem, pass).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid SSH private_key: {e}"),
                )
            })?;
        }
        if let Some(version) = &self.client_version {
            let trimmed = version.trim();
            if trimmed.is_empty()
                || !trimmed.starts_with("SSH-2.0-")
                || trimmed.contains(['\r', '\n'])
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SSH client_version must start with SSH-2.0- without newlines",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshServerConfig {
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorized_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
}

impl std::fmt::Debug for SshServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshServerConfig")
            .field("username", &self.username)
            .field("has_password", &self.password.is_some())
            .field("has_authorized_key", &self.authorized_key.is_some())
            .finish()
    }
}

struct SshClientHandler {
    expected_host_keys: Vec<String>,
}

fn match_host_key(key: &PublicKey, expected: &[String]) -> bool {
    if expected.is_empty() {
        return true;
    }
    let openssh = key.to_openssh().ok();
    let fp_sha256 = key.fingerprint(HashAlg::Sha256).to_string();
    for entry in expected {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = PublicKey::from_openssh(trimmed)
            && parsed.key_data() == key.key_data()
        {
            return true;
        }
        if let Some(ref own) = openssh
            && own == trimmed
        {
            return true;
        }
        if fp_sha256 == trimmed || fp_sha256.strip_prefix("SHA256:") == Some(trimmed) {
            return true;
        }
    }
    false
}

impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if self.expected_host_keys.is_empty() {
            return Ok(true);
        }
        let pub_key: std::borrow::Cow<'_, PublicKey> = match server_public_key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => {
                std::borrow::Cow::Borrowed(key)
            }
            russh::keys::PublicKeyOrCertificate::Certificate(cert) => {
                std::borrow::Cow::Owned(PublicKey::new(cert.public_key().clone(), ""))
            }
        };
        Ok(match_host_key(&pub_key, &self.expected_host_keys))
    }
}

struct SshChannelStream {
    inner: Mutex<ChannelStream<client::Msg>>,
    peer: Option<std::net::SocketAddr>,
    _session: Arc<Handle<SshClientHandler>>,
}

impl AsyncRead for SshChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshChannelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.inner.get_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_shutdown(cx)
    }
}

impl AsyncPing for SshChannelStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for SshChannelStream {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.peer
    }
}

struct CachedSession {
    handle: Arc<Handle<SshClientHandler>>,
    route: Arc<dyn CarrierDialer>,
}

#[derive(Clone)]
pub struct SshTcpClientHandler {
    config: SshClientConfig,
    sessions: Arc<Mutex<Vec<CachedSession>>>,
}

impl std::fmt::Debug for SshTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshTcpClientHandler")
            .field("config", &self.config)
            .finish()
    }
}

impl SshTcpClientHandler {
    pub fn new(config: SshClientConfig) -> io::Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            sessions: Arc::new(Mutex::new(Vec::new())),
        })
    }

    async fn open_authenticated_session(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> io::Result<Arc<Handle<SshClientHandler>>> {
        let mut ssh_cfg = client::Config {
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 3,
            inactivity_timeout: Some(Duration::from_secs(120)),
            ..Default::default()
        };
        if let Some(banner) = &self.config.client_version {
            ssh_cfg.client_id = russh::SshId::Standard(banner.trim().to_owned().into());
        }

        let expected_host_keys = self.config.host_key.clone().unwrap_or_default();
        let handler = SshClientHandler { expected_host_keys };

        let mut handle = tokio::time::timeout(
            SETUP_TIMEOUT,
            client::connect_stream(Arc::new(ssh_cfg), stream, handler),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SSH handshake timed out"))?
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, format!("SSH handshake failed: {e}")))?;

        let mut authed = false;
        if let Some(pem) = self
            .config
            .private_key
            .as_deref()
            .filter(|k| !k.trim().is_empty())
        {
            let pass = self
                .config
                .private_key_passphrase
                .as_deref()
                .filter(|p| !p.is_empty());
            let priv_key = decode_secret_key(pem, pass).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid SSH private_key: {e}"),
                )
            })?;
            let hash_alg = if priv_key.algorithm().is_rsa() {
                handle
                    .best_supported_rsa_hash()
                    .await
                    .ok()
                    .flatten()
                    .flatten()
            } else {
                None
            };
            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(priv_key), hash_alg);
            let res = tokio::time::timeout(
                SETUP_TIMEOUT,
                handle.authenticate_publickey(&self.config.username, key_with_alg),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SSH publickey auth timed out"))?
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("SSH publickey auth error: {e}")))?;
            authed = res.success();
        }

        if !authed && let Some(password) = self.config.password.as_deref().filter(|p| !p.is_empty()) {
            let res = tokio::time::timeout(
                SETUP_TIMEOUT,
                handle.authenticate_password(&self.config.username, password),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SSH password auth timed out"))?
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("SSH password auth error: {e}")))?;
            authed = res.success();
        }

        if !authed {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SSH authentication failed",
            ));
        }

        Ok(Arc::new(handle))
    }

    async fn session_for(
        &self,
        route: &Arc<dyn CarrierDialer>,
        stream: Option<Box<dyn AsyncStream>>,
    ) -> io::Result<(Arc<Handle<SshClientHandler>>, bool)> {
        if stream.is_none() {
            let mut sessions = self.sessions.lock();
            if let Some(index) = sessions
                .iter()
                .position(|c| c.route.route_key() == route.route_key() && !c.handle.is_closed())
            {
                let cached = sessions.remove(index);
                let handle = cached.handle.clone();
                sessions.push(cached);
                return Ok((handle, true));
            }
        }

        let stream = match stream {
            Some(s) => s,
            None => route.open_stream().await?,
        };
        let handle = self.open_authenticated_session(stream).await?;
        let mut retired = Vec::new();
        {
            let mut sessions = self.sessions.lock();
            let mut index = 0;
            while index < sessions.len() {
                if sessions[index].handle.is_closed()
                    || sessions[index].route.route_key() == route.route_key()
                {
                    retired.push(sessions.remove(index));
                } else {
                    index += 1;
                }
            }
            if sessions.len() == MAX_CACHED_SESSIONS {
                retired.push(sessions.remove(0));
            }
            sessions.push(CachedSession {
                handle: handle.clone(),
                route: route.clone(),
            });
        }
        drop(retired);
        Ok((handle, false))
    }

    fn evict_session(&self, handle: &Arc<Handle<SshClientHandler>>) {
        let mut sessions = self.sessions.lock();
        if let Some(pos) = sessions.iter().position(|c| Arc::ptr_eq(&c.handle, handle)) {
            sessions.remove(pos);
        }
    }

    async fn open_channel(
        handle: Arc<Handle<SshClientHandler>>,
        target: &ResolvedLocation,
        peer: Option<std::net::SocketAddr>,
    ) -> io::Result<TcpClientSetupResult> {
        let host = target.location().address().to_string();
        let port = target.location().port() as u32;
        let channel = tokio::time::timeout(
            SETUP_TIMEOUT,
            handle.channel_open_direct_tcpip(host, port, "127.0.0.1", 0),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SSH channel open timed out"))?
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("SSH direct-tcpip failed: {e}"),
            )
        })?;
        let stream = channel.into_stream();
        Ok(TcpClientSetupResult {
            client_stream: Box::new(SshChannelStream {
                inner: Mutex::new(stream),
                peer,
                _session: handle,
            }),
            early_data: None,
        })
    }
}

#[async_trait]
impl TcpClientHandler for SshTcpClientHandler {
    fn has_session_pool(&self) -> bool {
        true
    }

    async fn connect_client_tcp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let route = transport.route.clone();
        let (handle, from_cache) = {
            let mut sessions = self.sessions.lock();
            if let Some(index) = sessions
                .iter()
                .position(|c| c.route.route_key() == route.route_key() && !c.handle.is_closed())
            {
                let cached = sessions.remove(index);
                let h = cached.handle.clone();
                sessions.push(cached);
                (Some(h), true)
            } else {
                (None, false)
            }
        };

        if let Some(handle) = handle {
            match Self::open_channel(handle.clone(), &target, None).await {
                Ok(res) => return Ok(res),
                Err(_) if from_cache => {
                    self.evict_session(&handle);
                }
                Err(e) => return Err(e),
            }
        }

        let stream = if from_cache {
            route.open_stream().await?
        } else {
            transport.open.await?
        };
        let (handle, _) = self.session_for(&route, Some(stream)).await?;
        Self::open_channel(handle, &target, None).await
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let peer = client_stream.peer_addr();
        let handle = self.open_authenticated_session(client_stream).await?;
        Self::open_channel(handle, &remote_location, peer).await
    }
}

#[cfg(feature = "test-servers")]
#[derive(Debug)]
pub struct SshTcpServerHandler {
    username: String,
    password: Option<String>,
    authorized_key: Option<PublicKey>,
    server_config: Arc<russh::server::Config>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
}

#[cfg(feature = "test-servers")]
impl SshTcpServerHandler {
    pub fn new(
        config: SshServerConfig,
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
    ) -> io::Result<Self> {
        let host_key = match config.host_key.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(pem) => decode_secret_key(pem, None)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SSH server host_key: {e}")))?,
            None => russh::keys::PrivateKey::random(
                &mut rand::rng(),
                russh::keys::Algorithm::Ed25519,
            )
            .map_err(|e| io::Error::other(format!("failed to generate SSH host key: {e}")))?,
        };
        let authorized_key = match config
            .authorized_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            Some(line) => Some(PublicKey::from_openssh(line.trim()).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid SSH authorized_key: {e}"),
                )
            })?),
            None => None,
        };
        let mut server_config = russh::server::Config::default();
        server_config.keys.push(host_key);
        server_config.auth_rejection_time = Duration::from_millis(20);
        server_config.auth_rejection_time_initial = Some(Duration::ZERO);
        Ok(Self {
            username: config.username,
            password: config.password,
            authorized_key,
            server_config: Arc::new(server_config),
            selector,
            resolver,
        })
    }
}

#[cfg(feature = "test-servers")]
struct SshServerSessionHandler {
    username: String,
    password: Option<String>,
    authorized_key: Option<PublicKey>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    peer: Option<std::net::SocketAddr>,
}

#[cfg(feature = "test-servers")]
impl russh::server::Handler for SshServerSessionHandler {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        let user_ok = bool::from(user.as_bytes().ct_eq(self.username.as_bytes()));
        let pass_ok = self
            .password
            .as_deref()
            .is_some_and(|expected| bool::from(password.as_bytes().ct_eq(expected.as_bytes())));
        if user_ok && pass_ok {
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<russh::server::Auth, Self::Error> {
        let user_ok = bool::from(user.as_bytes().ct_eq(self.username.as_bytes()));
        let key_ok = self
            .authorized_key
            .as_ref()
            .is_some_and(|expected| expected.key_data() == key.public_key.key_data());
        if user_ok && key_ok {
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::reject())
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let Ok(port) = u16::try_from(port_to_connect) else {
            return Ok(());
        };
        let Ok(remote_location) = NetLocation::from_str(&format!("{host_to_connect}:{port}"), None)
        else {
            return Ok(());
        };
        if PreparedTcp::new(&self.selector, remote_location.clone(), Vec::new()).is_err() {
            return Ok(());
        }
        reply.accept().await;

        let selector = self.selector.clone();
        let resolver = self.resolver.clone();
        let peer = self.peer;
        crate::network_tasks::spawn(async move {
            let channel_stream = channel.into_stream();
            let Ok(prepared) = PreparedTcp::new(&selector, remote_location, Vec::new()) else {
                return;
            };
            let prepared = prepared.with_source(peer);
            let mut stream_dummy = Box::new(SshServerChannelAdapter {
                inner: Mutex::new(channel_stream),
                peer,
            }) as Box<dyn AsyncStream>;
            let Ok(route) = prepared.route(&mut stream_dummy, &selector, &resolver).await else {
                return;
            };
            let Ok(Ok(routed)) = tokio::time::timeout(Duration::from_secs(30), route.connect(&resolver)).await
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
                if write_all(&mut stream_dummy, &data).await.is_err()
                    || tokio::io::AsyncWriteExt::flush(&mut stream_dummy)
                        .await
                        .is_err()
                {
                    return;
                }
            }
            if !routed.prefix.is_empty() {
                if write_all(&mut client_stream, &routed.prefix).await.is_err()
                    || tokio::io::AsyncWriteExt::flush(&mut client_stream)
                        .await
                        .is_err()
                {
                    return;
                }
            }
            let _ = copy_bidirectional_with_sizes(
                &mut stream_dummy,
                &mut client_stream,
                false,
                false,
                32768,
                32768,
            )
            .await;
        });
        Ok(())
    }
}

#[cfg(feature = "test-servers")]
struct SshServerChannelAdapter {
    inner: Mutex<ChannelStream<russh::server::Msg>>,
    peer: Option<std::net::SocketAddr>,
}

#[cfg(feature = "test-servers")]
impl AsyncRead for SshServerChannelAdapter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_read(cx, buf)
    }
}

#[cfg(feature = "test-servers")]
impl AsyncWrite for SshServerChannelAdapter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.inner.get_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_shutdown(cx)
    }
}

#[cfg(feature = "test-servers")]
impl AsyncPing for SshServerChannelAdapter {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

#[cfg(feature = "test-servers")]
impl AsyncStream for SshServerChannelAdapter {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.peer
    }
}

#[cfg(feature = "test-servers")]
#[async_trait]
impl TcpServerHandler for SshTcpServerHandler {
    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let peer = server_stream.peer_addr();
        let config = self.server_config.clone();
        let handler = SshServerSessionHandler {
            username: self.username.clone(),
            password: self.password.clone(),
            authorized_key: self.authorized_key.clone(),
            selector: self.selector.clone(),
            resolver: self.resolver.clone(),
            peer,
        };
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            match russh::server::run_stream(config, server_stream, handler).await {
                Ok(session) => {
                    let _ = session.await;
                }
                Err(e) => {
                    log::debug!("SSH server session ended: {e}");
                }
            }
        })))
    }
}

#[cfg(all(test, feature = "test-servers"))]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct TestAsyncDuplex(tokio::io::DuplexStream);

    impl AsyncRead for TestAsyncDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TestAsyncDuplex {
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

    impl AsyncPing for TestAsyncDuplex {
        fn supports_ping(&self) -> bool {
            false
        }

        fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
            Poll::Ready(Ok(false))
        }
    }

    impl AsyncStream for TestAsyncDuplex {}

    #[tokio::test]
    async fn ssh_password_and_key_auth_roundtrip_and_host_key_check() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let host_priv = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let host_pub_openssh = host_priv.public_key().to_openssh().unwrap();
        let host_pem = host_priv.to_openssh(russh::keys::ssh_key::LineEnding::LF).unwrap().to_string();

        let user_priv = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let user_pub_openssh = user_priv.public_key().to_openssh().unwrap();
        let user_pem = user_priv.to_openssh(russh::keys::ssh_key::LineEnding::LF).unwrap().to_string();

        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let selector = Arc::new(
            crate::tcp::tcp_client_handler_factory::create_test_selector(
                vec![crate::config::ResolvedRuleConfig::default()],
                resolver.clone(),
            )
            .unwrap(),
        );

        let server = SshTcpServerHandler::new(
            SshServerConfig {
                username: "alice".to_owned(),
                password: Some("secret".to_owned()),
                authorized_key: Some(user_pub_openssh),
                host_key: Some(host_pem),
            },
            selector,
            resolver,
        )
        .unwrap();

        let target = ResolvedLocation::new(NetLocation::from_ip_addr(echo_addr.ip(), echo_addr.port()));

        // Password + host_key verification
        let (c_stream, s_stream) = tokio::io::duplex(64 * 1024);
        let TcpServerSetupResult::Session(srv_fut) = server
            .setup_server_stream(Box::new(TestAsyncDuplex(s_stream)))
            .await
            .unwrap()
        else {
            panic!("expected Session");
        };
        let srv_task = tokio::spawn(srv_fut);
        let client_pw = SshTcpClientHandler::new(SshClientConfig {
            username: "alice".to_owned(),
            password: Some("secret".to_owned()),
            private_key: None,
            private_key_passphrase: None,
            host_key: Some(vec![host_pub_openssh]),
            client_version: None,
        })
        .unwrap();
        let mut res = client_pw
            .setup_client_tcp_stream(Box::new(TestAsyncDuplex(c_stream)), target.clone())
            .await
            .unwrap();
        res.client_stream.write_all(b"hello-ssh-pw").await.unwrap();
        res.client_stream.flush().await.unwrap();
        let mut out = [0u8; 12];
        res.client_stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello-ssh-pw");
        drop(res);
        srv_task.abort();

        // Key auth roundtrip
        let (c_stream, s_stream) = tokio::io::duplex(64 * 1024);
        let TcpServerSetupResult::Session(srv_fut) = server
            .setup_server_stream(Box::new(TestAsyncDuplex(s_stream)))
            .await
            .unwrap()
        else {
            panic!("expected Session");
        };
        let srv_task = tokio::spawn(srv_fut);
        let client_key = SshTcpClientHandler::new(SshClientConfig {
            username: "alice".to_owned(),
            password: None,
            private_key: Some(user_pem),
            private_key_passphrase: None,
            host_key: None,
            client_version: None,
        })
        .unwrap();
        let mut res = client_key
            .setup_client_tcp_stream(Box::new(TestAsyncDuplex(c_stream)), target.clone())
            .await
            .unwrap();
        res.client_stream.write_all(b"hello-ssh-pk").await.unwrap();
        res.client_stream.flush().await.unwrap();
        let mut out = [0u8; 12];
        res.client_stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello-ssh-pk");
        drop(res);
        srv_task.abort();

        // Wrong host key rejected
        let (c_stream, s_stream) = tokio::io::duplex(64 * 1024);
        let TcpServerSetupResult::Session(srv_fut) = server
            .setup_server_stream(Box::new(TestAsyncDuplex(s_stream)))
            .await
            .unwrap()
        else {
            panic!("expected Session");
        };
        let srv_task = tokio::spawn(srv_fut);
        let bad_host = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap();
        let client_bad = SshTcpClientHandler::new(SshClientConfig {
            username: "alice".to_owned(),
            password: Some("secret".to_owned()),
            private_key: None,
            private_key_passphrase: None,
            host_key: Some(vec![bad_host]),
            client_version: None,
        })
        .unwrap();
        assert!(
            client_bad
                .setup_client_tcp_stream(Box::new(TestAsyncDuplex(c_stream)), target)
                .await
                .is_err()
        );
        srv_task.abort();
    }
}
