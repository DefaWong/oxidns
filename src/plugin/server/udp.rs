// SPDX-FileCopyrightText: 2025 Sven Shi
// SPDX-License-Identifier: GPL-3.0-or-later

//! UDP DNS server plugin
//!
//! Listens for DNS queries over UDP and processes them through a configured
//! entry plugin executor. Handles concurrent requests efficiently and manages
//! task spawning with automatic cleanup.

use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::Deserialize;
use socket2::Socket;
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tokio_util::task::TaskTracker;
use tracing::{debug, error, info, warn};

use crate::config::types::PluginConfig;
use crate::core::context::RequestMeta;
use crate::infra::error::{DnsError, Result};
use crate::infra::network::listen::{self, parse_listen_addr};
use crate::infra::network::transport::udp::UdpServerTransport;
use crate::infra::observability::metrics::{register_metric_source, unregister_metric_source};
use crate::plugin::dependency::DependencySpec;
use crate::plugin::server::{RequestHandle, Server, ServerMetrics};
use crate::plugin::{Plugin, PluginFactory};
use crate::plugin_factory;

const UDP_RECV_BUFFER_SIZE: usize = 65_535;
const UDP_SOCKET_BUFFER_SIZE: usize = 4 * 1024 * 1024;
#[cfg(any(target_os = "linux", test))]
const MAX_DEFAULT_UDP_WORKERS: usize = 8;

const SUPPORTS_REUSE_PORT: bool = cfg!(all(
    unix,
    not(any(
        target_os = "solaris",
        target_os = "illumos",
        target_os = "cygwin",
        target_os = "wasi"
    ))
));

/// UDP server configuration
#[derive(Deserialize)]
pub struct UdpServerConfig {
    /// Entry executor plugin tag to process incoming requests.
    ///
    /// - Must reference an existing executor plugin registered in
    ///   `PluginRegistry`.
    /// - All UDP-based DNS queries will be forwarded to this executor.
    entry: String,

    /// UDP listen address in `ip:port` or `:port` format (e.g., "0.0.0.0:53",
    /// ":53").
    ///
    /// - `:port` binds on `[::]:port` with dual-stack sockets enabled.
    /// - Must be a valid listen address or validation will fail.
    /// - Ensure the port is not occupied by other UDP listeners.
    listen: String,

    /// Number of concurrent `SO_REUSEPORT` UDP receive loops.
    ///
    /// Defaults to `available_parallelism().clamp(1, 8)` on Linux (where the
    /// kernel hash-distributes unicast UDP datagrams across `SO_REUSEPORT`
    /// sockets) and `1` on other platforms or when binding ephemeral port `0`.
    #[serde(default)]
    workers: Option<usize>,
}

/// UDP DNS server plugin
#[allow(unused)]
pub struct UdpServer {
    tag: String,
    listen: SocketAddr,
    workers: usize,
    request_handle: Arc<RequestHandle>,
    metrics: Arc<ServerMetrics>,
    shutdown_tx: watch::Sender<bool>,
    task_handles: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for UdpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpServer")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("workers", &self.workers)
            .finish()
    }
}

fn resolve_worker_count(configured: Option<usize>, listen: SocketAddr) -> Result<usize> {
    if let Some(workers) = configured {
        if workers == 0 {
            return Err(DnsError::plugin("UDP Server workers must be >= 1"));
        }
        if listen.port() == 0 {
            return Ok(1);
        }
        if workers > 1 && !SUPPORTS_REUSE_PORT {
            return Err(DnsError::plugin(
                "UDP Server workers > 1 requires SO_REUSEPORT support on this platform",
            ));
        }
        return Ok(workers);
    }

    if listen.port() == 0 {
        return Ok(1);
    }

    #[cfg(target_os = "linux")]
    {
        Ok(std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, MAX_DEFAULT_UDP_WORKERS))
    }

    #[cfg(not(target_os = "linux"))]
    {
        Ok(1)
    }
}

impl UdpServer {
    fn spawn_server_tasks(
        &self,
        wait_startup: bool,
    ) -> Result<Vec<oneshot::Receiver<std::result::Result<(), String>>>> {
        let mut handles = self
            .task_handles
            .lock()
            .map_err(|_| DnsError::runtime("UDP server task lock poisoned"))?;

        if !handles.is_empty() {
            return Ok(Vec::new());
        }

        let worker_count = self.workers.max(1);
        let mut startup_rxs = Vec::with_capacity(if wait_startup { worker_count } else { 0 });
        for worker_id in 0..worker_count {
            let addr = self.listen;
            let handler = self.request_handle.clone();
            let shutdown_rx = self.shutdown_tx.subscribe();
            let startup_tx = if wait_startup {
                let (tx, rx) = oneshot::channel();
                startup_rxs.push(rx);
                Some(tx)
            } else {
                None
            };
            handles.push(tokio::spawn(run_server(
                addr,
                worker_id,
                handler,
                shutdown_rx,
                startup_tx,
            )));
        }
        Ok(startup_rxs)
    }
}

#[async_trait]
impl Plugin for UdpServer {
    fn tag(&self) -> &str {
        self.tag.as_str()
    }

    async fn init(&mut self, _context: &crate::plugin::PluginInitContext<'_>) -> Result<()> {
        register_metric_source(self.metrics.clone())?;
        let result = async {
            let startup_rxs = self.spawn_server_tasks(true)?;
            for startup_rx in startup_rxs {
                match startup_rx.await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(DnsError::plugin(e)),
                    Err(_) => {
                        return Err(DnsError::plugin(
                            "UDP server startup channel closed unexpectedly",
                        ));
                    }
                }
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            // A plugin whose init fails is not installed in the runtime, so it
            // must release its own metric registration and startup tasks.
            let _ = self.destroy().await;
        } else {
            info!(
                listen = %self.listen,
                workers = self.workers,
                "UDP server listening"
            );
        }
        result
    }

    async fn destroy(&self) -> Result<()> {
        unregister_metric_source(&self.tag);
        let _ = self.shutdown_tx.send(true);
        let handles = {
            let mut guard = self
                .task_handles
                .lock()
                .map_err(|_| DnsError::runtime("UDP server task lock poisoned"))?;
            std::mem::take(&mut *guard)
        };
        let worker_count = handles.len();
        for handle in handles {
            let _ = handle.await;
        }
        if worker_count > 0 {
            info!(
                listen = %self.listen,
                workers = worker_count,
                "UDP server stopped"
            );
        }
        Ok(())
    }
}

impl Server for UdpServer {
    fn run(&self) {
        debug!(
            listen = %self.listen,
            workers = self.workers,
            "Spawning UDP server tasks"
        );
        if let Err(e) = self.spawn_server_tasks(false) {
            error!(plugin = %self.tag, error = %e, "Failed to spawn UDP server tasks");
        }
    }
}

/// Main UDP server loop
///
/// Creates a UDP stream, listens for incoming DNS queries, and spawns
/// handler tasks for each request. Uses a task tracker to manage request
/// lifetimes without polling completed tasks from the hot path.
#[hotpath::measure]
async fn run_server(
    addr: SocketAddr,
    worker_id: usize,
    handler: Arc<RequestHandle>,
    mut shutdown_rx: watch::Receiver<bool>,
    startup_tx: Option<oneshot::Sender<std::result::Result<(), String>>>,
) {
    let mut startup_tx = startup_tx;
    let socket = match build_udp_socket(addr) {
        Ok(s) => s,
        Err(e) => {
            if let Some(tx) = startup_tx.take() {
                let _ = tx.send(Err(format!("Failed to bind UDP socket to {}: {}", addr, e)));
            }
            error!(
                worker = worker_id,
                "Failed to bind UDP socket to {}: {}", addr, e
            );
            return;
        }
    };

    let transport = match UdpSocket::from_std(socket)
        .map_err(DnsError::from)
        .and_then(UdpServerTransport::new)
    {
        Ok(transport) => Arc::new(transport),
        Err(err) => {
            let message = format!("Failed to initialize UDP listener on {addr}: {err}");
            if let Some(tx) = startup_tx.take() {
                let _ = tx.send(Err(message.clone()));
            }
            error!(worker = worker_id, "{message}");
            return;
        }
    };

    if let Some(tx) = startup_tx.take() {
        let _ = tx.send(Ok(()));
    }
    debug!(listen = %addr, worker = worker_id, "UDP server worker listening");

    let mut buf = vec![0u8; UDP_RECV_BUFFER_SIZE];
    let tasks = TaskTracker::new();
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            recv = transport.read_message_from(&mut buf) => {
                match recv {
                    Ok((msg, reply_target)) => {
                        // Drop unsolicited responses before spawning a task.
                        // Unsupported query opcodes still need a NOTIMP reply
                        // from the shared request handler.
                        if msg.message_type() != crate::proto::MessageType::Query
                        {
                            debug!(
                                listen = %addr,
                                id = msg.id(),
                                "Dropping non-query UDP datagram before pipeline"
                            );
                            continue;
                        }
                        let src_addr = reply_target.peer_addr();
                        let max_payload = msg.max_payload();
                        let handler = handler.clone();
                        let transport = transport.clone();
                        tasks.spawn(async move {
                            let response = handler.handle_request(msg, src_addr, RequestMeta{server_name: None, url_path: None}).await;
                            // Use requester-advertised UDP payload limit (EDNS) when encoding
                            // response so oversize replies become TC=1 DNS messages, not raw truncation.
                            if let Err(e) =
                                transport.write_message_to(&response.response, reply_target, max_payload).await
                            {
                                warn!("Failed to send response to {}: {}", src_addr, e);
                            }
                        });
                    }
                    Err(e) if is_client_port_unreachable(&e) => {
                        debug!(listen = %addr, error = %e, "UDP reply destination is no longer listening");
                    }
                    // A malformed datagram only affects the attacker's own
                    // packet; keep decode failures at debug level so a
                    // garbage flood cannot drown the log at line rate.
                    Err(crate::infra::error::DnsError::Protocol(e)) => {
                        debug!(listen = %addr, error = %e, "Dropping malformed UDP datagram");
                    }
                    Err(e) => {
                        warn!("Error receiving message on UDP socket: {}", e);
                    }
                }
            }
        }
    }

    tasks.close();
    tasks.wait().await;
    debug!(listen = %addr, worker = worker_id, "UDP server worker stopped");
}

/// Classify only the Windows notification for a previous reply to a closed
/// port.
fn is_client_port_unreachable(error: &DnsError) -> bool {
    #[cfg(windows)]
    {
        matches!(error, DnsError::Io(error) if error.raw_os_error() == Some(windows::Win32::Networking::WinSock::WSAECONNRESET.0))
    }
    #[cfg(not(windows))]
    {
        let _ = error;
        false
    }
}

/// Build a UDP socket with reuse_address and reuse_port options when available
///
/// Creates a socket optimized for DNS server workloads with port reuse enabled.
pub fn build_udp_socket(addr: SocketAddr) -> Result<StdUdpSocket> {
    listen::build_udp_socket(addr, configure_udp_socket)
}

fn configure_udp_socket(sock: &Socket) {
    #[cfg(all(
        unix,
        not(any(
            target_os = "solaris",
            target_os = "illumos",
            target_os = "cygwin",
            target_os = "wasi"
        ))
    ))]
    let _ = sock.set_reuse_port(true);
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUFFER_SIZE);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUFFER_SIZE);
}

/// Factory for creating UDP server plugin instances
#[derive(Debug)]
#[plugin_factory("udp_server")]
pub struct UdpServerFactory {}

#[async_trait]
impl PluginFactory for UdpServerFactory {
    /// Get dependencies (the entry executor plugin)
    fn get_dependency_specs(&self, plugin_config: &PluginConfig) -> Vec<DependencySpec> {
        if let Some(args) = &plugin_config.args
            && let Ok(config) = serde_yaml_ng::from_value::<UdpServerConfig>(args.clone())
        {
            return vec![DependencySpec::executor("args.entry", config.entry)];
        }
        vec![]
    }

    fn create(
        &self,
        plugin_config: &PluginConfig,
        init_context: &crate::plugin::PluginInitContext<'_>,
    ) -> Result<crate::plugin::UninitializedPlugin> {
        let udp_config = serde_yaml_ng::from_value::<UdpServerConfig>(
            plugin_config
                .args
                .clone()
                .ok_or_else(|| DnsError::plugin("UDP Server requires configuration arguments"))?,
        )
        .map_err(|e| DnsError::plugin(format!("Failed to parse UDP Server config: {}", e)))?;
        let listen = parse_listen_addr(&udp_config.listen).map_err(|e| {
            DnsError::plugin(format!(
                "Invalid UDP listen address '{}': {}",
                udp_config.listen, e
            ))
        })?;

        let workers = resolve_worker_count(udp_config.workers, listen)?;

        // Resolve and type-check the entry executor using contextual
        // diagnostics.
        let entry_executor = init_context.executor("args.entry", &udp_config.entry)?;

        let metrics = Arc::new(ServerMetrics::new(plugin_config.tag.clone(), "udp"));

        Ok(crate::plugin::UninitializedPlugin::Server(Box::new(
            UdpServer {
                tag: plugin_config.tag.clone(),
                listen,
                workers,
                request_handle: Arc::new(RequestHandle {
                    entry_executor,
                    metrics: Some(metrics.clone()),
                }),
                metrics,
                shutdown_tx: watch::channel(false).0,
                task_handles: Mutex::new(Vec::new()),
            },
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr};

    use super::*;
    use crate::plugin::test_utils::plugin_config;

    #[test]
    fn only_windows_port_unreachable_is_a_client_notification() {
        assert_eq!(
            is_client_port_unreachable(&DnsError::Io(std::io::Error::from_raw_os_error(10054))),
            cfg!(windows)
        );
        for error in [
            DnsError::Io(std::io::ErrorKind::PermissionDenied.into()),
            DnsError::Io(std::io::ErrorKind::ConnectionReset.into()),
            DnsError::Io(std::io::Error::from_raw_os_error(10050)),
            DnsError::protocol("malformed DNS message (10054)"),
        ] {
            assert!(!is_client_port_unreachable(&error));
        }
    }

    #[test]
    fn test_udp_factory_requires_args() {
        let factory = UdpServerFactory {};
        let cfg = plugin_config("udp", "udp_server", None);
        assert!(crate::plugin::test_utils::create_plugin_for_test(&factory, &cfg).is_err());
    }

    #[test]
    fn test_build_udp_socket_accepts_port_only_shorthand() {
        let socket = build_udp_socket(parse_listen_addr(":0").unwrap())
            .expect("port-only shorthand should bind");
        let addr = socket
            .local_addr()
            .expect("socket should expose local address");

        assert_eq!(addr.ip(), IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_ne!(addr.port(), 0);
    }

    #[tokio::test]
    async fn test_udp_init_cleans_up_after_startup_failure() {
        use tokio::time::{Duration, timeout};

        use crate::plugin::test_utils::{create_plugin_for_test, test_registry};
        use crate::plugin::{PluginCreateContext, PluginInitContext, UninitializedPlugin};

        let blocker = Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;

            use windows::Win32::Networking::WinSock as ws;

            // Windows permits a second SO_REUSEADDR binding unless the first
            // socket explicitly reserves the address for exclusive use.
            // SAFETY: the live socket and DWORD option value have valid sizes.
            assert_eq!(
                unsafe {
                    ws::setsockopt(
                        ws::SOCKET(blocker.as_raw_socket() as usize),
                        ws::SOL_SOCKET,
                        ws::SO_EXCLUSIVEADDRUSE,
                        Some(&1u32.to_ne_bytes()),
                    )
                },
                0
            );
        }
        blocker
            .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        let config = plugin_config(
            "startup_hosts",
            "hosts",
            Some(serde_yaml_ng::from_str("entries: []").unwrap()),
        );
        let UninitializedPlugin::Executor(executor) =
            create_plugin_for_test(&crate::plugin::executor::hosts::HostsFactory, &config).unwrap()
        else {
            panic!("Expected a hosts executor");
        };
        let tag = "udp_failed_startup".to_string();
        let mut server = UdpServer {
            tag: tag.clone(),
            listen: blocker.local_addr().unwrap().as_socket().unwrap(),
            workers: 1,
            request_handle: Arc::new(RequestHandle {
                entry_executor: executor.into(),
                metrics: None,
            }),
            metrics: Arc::new(ServerMetrics::new(tag.clone(), "udp")),
            shutdown_tx: watch::channel(false).0,
            task_handles: Mutex::new(Vec::new()),
        };
        let create_context = PluginCreateContext::default();
        let context = PluginInitContext::new(test_registry(), tag, &create_context);
        let error = timeout(Duration::from_secs(2), server.init(&context))
            .await
            .unwrap()
            .unwrap_err();
        assert!(error.to_string().contains("Failed to bind UDP socket"));
        assert!(server.task_handles.lock().unwrap().is_empty());
        assert!(
            !crate::infra::observability::metrics::render_prometheus_metrics()
                .contains("udp_failed_startup")
        );
    }

    #[test]
    fn test_resolve_worker_count_bounds_and_validation() {
        let fixed_port: SocketAddr = "0.0.0.0:53".parse().unwrap();
        let ephemeral_port: SocketAddr = "127.0.0.1:0".parse().unwrap();

        assert!(resolve_worker_count(Some(0), fixed_port).is_err());
        assert_eq!(resolve_worker_count(Some(1), fixed_port).unwrap(), 1);
        assert_eq!(resolve_worker_count(Some(4), ephemeral_port).unwrap(), 1);
        assert_eq!(resolve_worker_count(None, ephemeral_port).unwrap(), 1);

        if SUPPORTS_REUSE_PORT {
            assert_eq!(resolve_worker_count(Some(4), fixed_port).unwrap(), 4);
        } else {
            assert!(resolve_worker_count(Some(4), fixed_port).is_err());
        }

        let default_workers = resolve_worker_count(None, fixed_port).unwrap();
        if cfg!(target_os = "linux") {
            assert!((1..=MAX_DEFAULT_UDP_WORKERS).contains(&default_workers));
        } else {
            assert_eq!(default_workers, 1);
        }
    }

    #[test]
    fn test_udp_factory_rejects_zero_workers() {
        let factory = UdpServerFactory {};
        let cfg = plugin_config(
            "udp",
            "udp_server",
            Some(
                serde_yaml_ng::from_str(
                    r#"
entry: main_seq
listen: "127.0.0.1:5353"
workers: 0
"#,
                )
                .unwrap(),
            ),
        );
        let err = crate::plugin::test_utils::create_plugin_for_test(&factory, &cfg)
            .err()
            .expect("workers: 0 should be rejected")
            .to_string();
        assert!(
            err.contains("workers must be >= 1"),
            "unexpected err: {err}"
        );
    }
}
