// ShadowICBM JNI extensions appended to shoes src/ffi/android.rs during build.

mod shadowicbm_ext {
    use std::collections::HashMap;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicI64, Ordering};

    use jni::objects::{JClass, JString};
    use jni::sys::jlong;
    use jni::{EnvUnowned, Outcome};
    use tokio::task::JoinHandle;

    use crate::config::{ResolvedConfig, compile_configs, convert_cert_paths, load_config_str};
    use crate::dns::{build_dns_registry_for_runtime, check_interception};
    use crate::tcp::tcp_server::start_servers;

    struct StandaloneServerHandle {
        runtime: tokio::runtime::Runtime,
        tasks: Vec<JoinHandle<()>>,
        wireguard: crate::wireguard::Running,
        certificates: crate::certificates::Registry,
        _dns_snapshots: crate::dns::DnsSnapshotTask,
    }

    static NEXT_SERVER_ID: AtomicI64 = AtomicI64::new(1);
    static STANDALONE_SERVERS: OnceLock<parking_lot::Mutex<HashMap<i64, StandaloneServerHandle>>> =
        OnceLock::new();

    fn servers_map() -> &'static parking_lot::Mutex<HashMap<i64, StandaloneServerHandle>> {
        STANDALONE_SERVERS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
    }

    fn return_jstring<'local>(mut unowned: EnvUnowned<'local>, value: Option<&str>) -> JString<'local> {
        let Some(text) = value else {
            return JString::null();
        };
        match unowned.with_env(|env| env.new_string(text)).into_outcome() {
            Outcome::Ok(s) => s,
            _ => JString::null(),
        }
    }

    fn extract_jstring<'local>(
        unowned: &mut EnvUnowned<'local>,
        input: &JString<'local>,
    ) -> Result<String, String> {
        match unowned
            .with_env(|env| env.get_string(input).map(|s| s.to_string()))
            .into_outcome()
        {
            Outcome::Ok(s) => Ok(s),
            Outcome::Err(e) => Err(format!("JNI string error: {e}")),
            Outcome::Panic(_) => Err("JNI panic reading string".to_string()),
        }
    }

    #[cfg(feature = "test-servers")]
    pub(crate) fn validate_config_sync(config_yaml: &str) -> Result<(), String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("runtime error: {e}"))?;
        let yaml = config_yaml.to_owned();
        rt.block_on(async move {
            let configs = load_config_str(&yaml).map_err(|e| e.to_string())?;
            let (configs, _) = convert_cert_paths(configs)
                .await
                .map_err(|e| e.to_string())?;
            let mut validated = compile_configs(configs)
                .await
                .map_err(|e| e.to_string())?;
            validated
                .validate_ffi_support()
                .map_err(|e| e.to_string())?;
            check_interception(&validated.configs, &validated.dns_groups)
                .await
                .map_err(|e| e.to_string())?;
            let _ = crate::certificates::Registry::prepare(&mut validated, None)
                .await
                .map_err(|e| e.to_string())?;
            Ok(())
        })
    }

    fn start_standalone_server(config_yaml: &str) -> Result<i64, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("runtime error: {e}"))?;
        let yaml = config_yaml.to_owned();
        let (tasks, wireguard, certificates, dns_snapshots) = runtime.block_on(async move {
            let configs = load_config_str(&yaml).map_err(|e| e.to_string())?;
            let (configs, _) = convert_cert_paths(configs)
                .await
                .map_err(|e| e.to_string())?;
            let mut validated = compile_configs(configs)
                .await
                .map_err(|e| e.to_string())?;
            validated
                .validate_ffi_support()
                .map_err(|e| e.to_string())?;
            check_interception(&validated.configs, &validated.dns_groups)
                .await
                .map_err(|e| e.to_string())?;
            let mut certificates = crate::certificates::Registry::prepare(&mut validated, None)
                .await
                .map_err(|e| e.to_string())?;
            let wireguard_prep = crate::wireguard::Prepared::new(&mut validated)
                .await
                .map_err(|e| e.to_string())?;
            let crate::config::ValidatedConfigs {
                configs: validated_configs,
                dns_groups,
                global_limits,
                ..
            } = validated;
            let mut dns_registry =
                build_dns_registry_for_runtime(dns_groups, global_limits, None, &[], false)
                    .await
                    .map_err(|e| e.to_string())?;
            let dns_snapshots = dns_registry.snapshot_task();

            let mut wireguard_running = crate::wireguard::Running::default();
            if let Err(err) = wireguard_prep
                .start(&mut dns_registry, &mut wireguard_running)
                .await
            {
                wireguard_running.stop().await;
                return Err(err.to_string());
            }

            let mut tasks: Vec<JoinHandle<()>> = Vec::new();
            for cfg in validated_configs {
                if let ResolvedConfig::Server(sc) = cfg {
                    #[cfg(not(feature = "test-servers"))]
                    {
                        let is_loopback_http = matches!(
                            &sc.protocol,
                            crate::config::ResolvedServerProxyConfig::Http { .. }
                        ) && match &sc.bind_location {
                            crate::config::BindLocation::Address(addrs) => addrs.iter().all(|a| {
                                a.to_socket_addrs()
                                    .is_ok_and(|s| !s.is_empty() && s.iter().all(|sa| sa.ip().is_loopback()))
                            }),
                            _ => false,
                        };
                        if !is_loopback_http {
                            for t in &tasks {
                                t.abort();
                            }
                            wireguard_running.stop().await;
                            return Err("Only loopback HTTP probe servers are permitted in release builds".to_owned());
                        }
                    }
                    let resolver = dns_registry.get_for_server(sc.dns.as_ref());
                    match start_servers(ResolvedConfig::Server(sc), resolver).await {
                        Ok(handles) => tasks.extend(handles),
                        Err(err) => {
                            for t in &tasks {
                                t.abort();
                            }
                            wireguard_running.stop().await;
                            return Err(err.to_string());
                        }
                    }
                }
            }
            certificates.start().await;
            Ok::<_, String>((tasks, wireguard_running, certificates, dns_snapshots))
        })?;

        let id = NEXT_SERVER_ID.fetch_add(1, Ordering::SeqCst);
        servers_map().lock().insert(
            id,
            StandaloneServerHandle {
                runtime,
                tasks,
                wireguard,
                certificates,
                _dns_snapshots: dns_snapshots,
            },
        );
        Ok(id)
    }

    #[cfg(feature = "test-servers")]
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_shoesproxy_ShoesNative_checkConfig<'local>(
        mut unowned: EnvUnowned<'local>,
        _class: JClass<'local>,
        config_yaml: JString<'local>,
    ) -> JString<'local> {
        let yaml = match extract_jstring(&mut unowned, &config_yaml) {
            Ok(s) => s,
            Err(e) => return return_jstring(unowned, Some(&e)),
        };
        match validate_config_sync(&yaml) {
            Ok(()) => return_jstring(unowned, None),
            Err(e) => return_jstring(unowned, Some(&e)),
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_shoesproxy_ShoesNative_startServer<'local>(
        mut unowned: EnvUnowned<'local>,
        _class: JClass<'local>,
        config_yaml: JString<'local>,
    ) -> JString<'local> {
        let yaml = match extract_jstring(&mut unowned, &config_yaml) {
            Ok(s) => s,
            Err(e) => return return_jstring(unowned, Some(&format!("ERR:{e}"))),
        };
        match start_standalone_server(&yaml) {
            Ok(id) => return_jstring(unowned, Some(&format!("OK:{id}"))),
            Err(e) => return_jstring(unowned, Some(&format!("ERR:{e}"))),
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_shoesproxy_ShoesNative_stopServer(
        _env: EnvUnowned,
        _class: JClass,
        handle: jlong,
    ) {
        let removed = servers_map().lock().remove(&handle);
        if let Some(mut srv) = removed {
            srv.runtime.block_on(async {
                for t in &srv.tasks {
                    t.abort();
                }
                for t in srv.tasks.drain(..) {
                    let _ = t.await;
                }
                srv.certificates.shutdown().await;
                srv.wireguard.stop().await;
            });
            srv.runtime
                .shutdown_timeout(std::time::Duration::from_secs(2));
        }
    }
}
