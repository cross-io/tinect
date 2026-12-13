//! Process-level daemon lifecycle.
//!
//! [`RunningDaemon`] owns everything a started daemon acquires. A startup
//! failure and a normal stop release it through the same
//! [`RunningDaemon::stop`], so the two paths cannot disagree.

use super::circuit_reconciler::{
    CircuitReconcileContext, serve_ensure_requests, start as start_circuit_reconciler,
};
use super::control_handler::wait_for_any_link;
use super::link_lifecycle::start_links;
use super::network_lifecycle::{NetworkResources, managed_overlay_prefixes};
use super::route_refresh::RouteRefresh;
use super::route_snapshot::build_route_snapshot;
#[cfg(target_os = "linux")]
use super::support::healthy_route_prefixes;
use super::support::{collect_underlay_endpoints, initial_tun_mtu};
use crate::{
    circuit::Router, config::Config, daemon::runtime::Runtime, dataplane, identity::NodeDirectory,
    platform, status, task::DaemonSupervisor,
};
use anyhow::{Context, Result, anyhow};
use std::{collections::HashSet, future::Future, path::PathBuf, sync::Arc};

/// Wait for the platform shutdown signal without starting any network work.
pub(crate) async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("installing SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
pub(crate) async fn up(config: PathBuf, dry_run: bool) -> Result<()> {
    let c = Config::load(&config)?;
    up_loaded(c, dry_run, shutdown_signal()).await
}

/// Run a validated daemon configuration until the supplied shutdown future
/// completes. Keeping the shutdown source injectable makes the full startup
/// and cleanup lifecycle testable without sending a process-wide signal.
async fn up_loaded(
    config: Config,
    dry_run: bool,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let runtime = Runtime::new(config.clone())?;
    let plan = platform::network_plan(
        &config.tun,
        config.managed_routes,
        !config.allowed_routes.is_empty(),
        config
            .direct
            .as_ref()
            .map(|direct| (direct.fwmark, direct.conntrack_zone)),
        config.post_up.as_ref().map(|commands| commands.as_slice()),
        !dry_run,
    )?;
    if dry_run {
        println!("network plan (dry run):");
        for command in plan {
            println!("  {}", command.join(" "))
        }
        return Ok(());
    }
    let daemon = RunningDaemon::start(config, runtime).await?;
    shutdown.await;
    daemon.stop().await;
    Ok(())
}

/// A started daemon and every resource it acquired.
///
/// Startup records each resource here as soon as it is acquired: supervised
/// workers in the supervisor, Links in the runtime registry, and host-network
/// state in the [`NetworkResources`] ledger. [`Self::stop`] releases them in a
/// fixed order whether startup failed part way or the daemon ran to shutdown.
struct RunningDaemon {
    /// The validated configuration plus platform-resolved values (the
    /// allocated TUN name) that hooks, firewalls and cleanup must target.
    /// Workers use the immutable [`Runtime::config`] snapshot instead.
    config: Config,
    runtime: Runtime,
    supervisor: DaemonSupervisor,
    network: NetworkResources,
    /// The healthy-route set until the route refresher takes it over. One
    /// still held here is released after network cleanup.
    #[cfg(target_os = "linux")]
    healthy_set: Option<platform::HealthyRouteSetManager>,
}

/// Values established by startup before the TUN data plane starts.
struct Services {
    /// The node identity, loaded once and shared with every worker. Workers
    /// must never re-read the key file at runtime: if the file disappears or
    /// is corrupted mid-flight, a worker would fail (or panic) and leave the
    /// destination or LSA advertisement permanently unrecoverable.
    identity: Arc<ed25519_dalek::SigningKey>,
    /// Every runtime name <-> identity lookup goes through this directory, so
    /// no worker needs the key file or re-parses a configured peer key.
    directory: Arc<NodeDirectory>,
    router: Arc<Router>,
}

impl RunningDaemon {
    async fn start(config: Config, runtime: Runtime) -> Result<Self> {
        let mut daemon = Self {
            config,
            runtime,
            supervisor: DaemonSupervisor::default(),
            network: NetworkResources::default(),
            #[cfg(target_os = "linux")]
            healthy_set: None,
        };
        match daemon.start_services().await {
            Ok(()) => Ok(daemon),
            Err(error) => {
                daemon.stop().await;
                Err(error)
            }
        }
    }

    async fn start_services(&mut self) -> Result<()> {
        let socket = self.config.status_socket();
        let status_listener =
            status::bind_status_socket(&socket).context("binding status socket")?;
        let status_state = self.runtime.state.clone();
        let status_cancellation = self.supervisor.token();
        self.supervisor.spawn_background(async move {
            if let Err(error) = status::serve_bound_until_cancelled(
                status_listener,
                status_state,
                status_cancellation,
            )
            .await
            {
                tracing::warn!(error = %error, "status socket stopped");
            }
        });
        #[cfg(target_os = "linux")]
        {
            self.healthy_set = platform::HealthyRouteSetManager::open(
                self.config.nft_healthy_set.clone().unwrap_or_default(),
            )
            .map_err(|error| anyhow!("opening nft_healthy_set manager: {error}"))?;
        }
        if let Some(bind) = self.config.runtime.metrics_listen {
            let metrics_state = self.runtime.state.clone();
            let metrics_cancellation = self.supervisor.token();
            self.supervisor.spawn_background(async move {
                if let Err(error) =
                    status::serve_metrics_until_cancelled(bind, metrics_state, metrics_cancellation)
                        .await
                {
                    tracing::warn!(error = %error, "metrics listener stopped");
                }
            });
        }
        let identity = Arc::new(
            self.config
                .load_identity()
                .context("loading node identity key")?,
        );
        let directory = Arc::new(self.config.node_directory(&identity.verifying_key()));
        let (router, _listen_addr) = start_links(
            &self.config,
            &self.runtime,
            self.supervisor.clone(),
            &identity,
            &directory,
        )
        .await?;
        let circuits = self.runtime.circuits.clone();
        let lease_router = router.clone();
        let lease_cancellation = self.supervisor.token();
        self.supervisor.spawn_background(async move {
            circuits
                .expire_leases(&lease_router, lease_cancellation)
                .await;
        });
        self.runtime.state.write().await.status.node_identity = Some(directory.local().to_string());
        super::start_status_refresh(
            self.runtime.state.clone(),
            self.runtime.links.clone(),
            self.runtime.topology.clone(),
            self.runtime.observability.clone(),
            directory.clone(),
            self.supervisor.clone(),
        )
        .await;
        super::start_topology_advertisements(
            &self.config,
            &identity,
            self.runtime.links.clone(),
            self.runtime.topology.clone(),
            self.runtime.state.clone(),
            self.supervisor.clone(),
        )
        .await;
        start_circuit_reconciler(
            &self.runtime,
            identity.clone(),
            directory.clone(),
            self.supervisor.clone(),
        )
        .await;
        if owns_tun(&self.config) {
            self.start_tun(&Services {
                identity,
                directory,
                router,
            })
            .await?;
        }
        tracing::info!(node = %self.config.id, status_socket = %socket, listen = self.config.listen.map(tracing::field::display), "daemon started");
        Ok(())
    }

    /// TUN lifetime belongs to the node, not to the first authenticated
    /// peer. A peer-to-peer node always listens; it may be started before its
    /// neighbours and must become usable when they connect later.
    async fn start_tun(&mut self, services: &Services) -> Result<()> {
        let has_routes = has_routes(&self.config);
        let mut tun_config = self.config.tun.clone();
        if has_routes {
            tun_config.mtu = initial_tun_mtu(&self.config);
        }
        let device = platform::create_tun(&tun_config)
            .map_err(|error| anyhow!("creating TUN device: {error}"))?;
        self.network.tun_device = Some(device.clone());
        let tun_name = device
            .name()
            .map_err(|error| anyhow!("resolving TUN device name: {error}"))?;
        platform::configure_tun_addresses(&tun_name, &tun_config.addresses)
            .await
            .map_err(|error| anyhow!("configuring TUN addresses: {error}"))?;
        // An empty name asks the TUN backend to allocate one. Persist the
        // actual kernel name before any route, firewall, hook, or shutdown
        // path uses the configuration, otherwise those operations target "".
        self.config.tun.name = tun_name.clone();
        self.network.tun_name = Some(tun_name);
        let mut active_managed_routes = HashSet::new();
        if has_routes && self.config.managed_routes {
            let underlay = collect_underlay_endpoints(&self.config, &self.runtime.dns).await;
            active_managed_routes = self
                .network
                .install_managed_routes(
                    &self.config.tun.name,
                    managed_overlay_prefixes(&self.config),
                    &underlay,
                )
                .await
                .map_err(|error| anyhow!("installing overlay routes: {error}"))?;
        }
        let direct_egress = self
            .config
            .direct
            .as_ref()
            .map(|config| {
                dataplane::DirectEgress::open(config.dscp, config.conntrack_zone, config.fallback)
            })
            .transpose()
            .map_err(|error| anyhow!("opening direct egress: {error}"))?;
        let egress = dataplane::EgressPolicy {
            names: Arc::new(
                services
                    .directory
                    .peers()
                    .map(|(name, _, key)| (key, name.to_owned()))
                    .collect(),
            ),
            allowed_routes: Arc::new(self.config.allowed_routes.clone()),
            allowed_local_ports: Arc::new(self.config.allowed_local_ports.clone()),
            local_addresses: Arc::new(self.config.tun.addresses.clone()),
            metrics: self.runtime.observability.clone(),
        };
        let source_policy = dataplane::SourceAddressPolicy::from_config(
            &self.config,
            self.runtime.observability.clone(),
        );
        let accepts_transit = self
            .config
            .peers
            .values()
            .any(|peer| peer.allows_transit(self.config.allow_transit));
        if has_routes || has_egress_acl(&self.config) || self.config.direct.is_some() {
            let fake_ip = self.config.fake_ip.clone().map(|config| {
                Arc::new(crate::fake_ip::FakeIpRuntime::new(
                    config,
                    self.config.route_sets.clone(),
                    self.config.domain_site_ids(),
                    self.config
                        .tun
                        .addresses
                        .iter()
                        .map(|address| address.addr())
                        .collect(),
                    self.runtime.observability.clone(),
                ))
            });
            self.start_route_dataplane(
                services,
                device,
                dataplane::RouterEgress {
                    remote: egress,
                    source_policy,
                    direct: direct_egress.clone(),
                    clamp_mss: self.config.tun.clamp_mss,
                    fake_ip,
                    return_flows: self.runtime.circuits.return_flows.clone(),
                },
                active_managed_routes,
            )
            .await?;
        // A Link has exactly one QUIC DATAGRAM receiver. A transit node's
        // relay worker owns that receiver once a circuit is installed, so it
        // must never also start the legacy plain TUN bridge. Keep the TUN
        // itself for local addressing and diagnostics, but do not feed
        // circuit traffic through it.
        } else if !accepts_transit
            && let Some(link) = wait_for_any_link(
                &self.runtime.links,
                &self.runtime.circuits.opens,
                std::time::Duration::from_secs(10),
            )
            .await
        {
            dataplane::spawn_tun_link(device, link, egress, source_policy, self.supervisor.clone());
        } else if accepts_transit {
            tracing::info!(
                tun = %self.config.tun.name,
                "transit-capable node TUN is local-only; encrypted circuit traffic bypasses it"
            );
        } else {
            tracing::warn!(
                "TUN is ready but no authenticated peer is available for the un-routed data plane"
            );
        }
        self.apply_host_firewall()?;
        if let Some(direct) = &direct_egress {
            direct.activate();
        }
        self.run_post_up()?;
        tracing::info!(tun = %self.config.tun.name, "TUN attached; waiting peers and routes reconcile dynamically");
        Ok(())
    }

    /// Start the secure TUN router together with the FakeIP DNS service and
    /// the workers that keep its circuits and route bindings current.
    async fn start_route_dataplane(
        &mut self,
        services: &Services,
        device: platform::TunDevice,
        egress: dataplane::RouterEgress,
        active_managed_routes: HashSet<ipnet::IpNet>,
    ) -> Result<()> {
        let runtime = &self.runtime;
        let circuits = &runtime.circuits;
        let fake_ip = egress.fake_ip.clone();
        let route_snapshot = build_route_snapshot(
            &self.config,
            &services.directory,
            &runtime.links,
            &runtime.topology,
            &circuits.opens,
        )
        .await;
        #[cfg(target_os = "linux")]
        if let Some(manager) = self.healthy_set.as_mut() {
            manager
                .reconcile(&healthy_route_prefixes(&route_snapshot, fake_ip.as_deref()))
                .map_err(|error| anyhow!("reconciling nft healthy-route set: {error}"))?;
        }
        let router = dataplane::spawn_tun_router_secure(
            device,
            route_snapshot,
            runtime.links.lock().values().cloned().collect::<Vec<_>>(),
            services.identity.clone(),
            egress,
            runtime.observability.clone(),
            dataplane::InboundDispatch {
                identity: services.identity.clone(),
                sessions: circuits.sessions.clone(),
                cancellation: self.supervisor.token(),
                circuit_opens: circuits.opens.clone(),
                circuit_router: services.router.clone(),
                circuit_dns: circuits.circuit_dns.clone(),
            },
            self.supervisor.clone(),
        );
        if let Some(service) = fake_ip.clone() {
            let (udp, tcp) = service
                .bind()
                .await
                .map_err(|error| error.context("binding FakeIP DNS listener"))?;
            let cancellation = self.supervisor.token();
            self.supervisor.spawn_background(async move {
                if let Err(error) = service.serve_bound(udp, tcp, cancellation).await {
                    tracing::error!(error = %error, "FakeIP DNS service stopped");
                }
            });
        }
        self.supervisor
            .spawn_background(serve_ensure_requests(CircuitReconcileContext::new(
                runtime,
                services.identity.clone(),
                services.directory.clone(),
                self.supervisor.clone(),
            )));
        let managed_routes = if self.config.managed_routes && has_routes(&self.config) {
            Some(
                self.network
                    .managed_overlay_routes(active_managed_routes)
                    .await,
            )
        } else {
            None
        };
        let refresh = RouteRefresh {
            config: runtime.config.clone(),
            directory: services.directory.clone(),
            links: runtime.links.clone(),
            topology: runtime.topology.clone(),
            opens: circuits.opens.clone(),
            router,
            tun_name: self.config.tun.name.clone(),
            managed_routes,
            initial_tun_mtu: initial_tun_mtu(&self.config),
            #[cfg(target_os = "linux")]
            fake_ip,
            #[cfg(target_os = "linux")]
            healthy_set: self.healthy_set.take(),
        };
        self.supervisor
            .spawn_background(refresh.run(self.supervisor.token()));
        Ok(())
    }

    fn apply_host_firewall(&mut self) -> Result<()> {
        let c = &self.config;
        let network = &mut self.network;
        if !c.allowed_routes.is_empty() {
            network.exit_network = Some(
                platform::apply_exit_network(&c.tun)
                    .map_err(|error| anyhow!("applying exit network: {error}"))?,
            );
        }
        network.tun_input_firewall = Some(
            platform::apply_tun_input_firewall(&c.tun)
                .map_err(|error| anyhow!("applying TUN input firewall: {error}"))?,
        );
        network.direct_firewall = Some(
            platform::apply_direct_firewall(&c.tun, c.direct.as_ref())
                .map_err(|error| anyhow!("applying direct firewall: {error}"))?,
        );
        network.direct_nat = Some(
            platform::apply_direct_nat(&c.tun, c.direct.as_ref(), c.managed_routes)
                .map_err(|error| anyhow!("applying direct NAT: {error}"))?,
        );
        Ok(())
    }

    fn run_post_up(&mut self) -> Result<()> {
        // `pre_down` undoes `post_up`, so shutdown owes it from the moment
        // `post_up` is attempted, including when it fails part way.
        self.network.lifecycle_hooks_active = true;
        if let Some(commands) = &self.config.post_up {
            platform::run_lifecycle_hooks(commands.as_slice(), &self.config.tun.name, "post_up")
                .map_err(|error| anyhow!("running post_up lifecycle hooks: {error}"))?;
        }
        Ok(())
    }

    /// The single teardown path, for a normal stop and a failed startup
    /// alike: close Links, stop supervised workers, run `pre_down` if
    /// `post_up` was attempted, then release the host-network ledger.
    async fn stop(mut self) {
        let state = &self.runtime.state;
        // Shutdown must retain cleanup ownership until recovery completes.
        {
            let mut daemon = state.write().await;
            daemon.status.shutting_down = true;
            daemon.status.supervised_tasks = self.supervisor.task_count();
        }
        // Closing Links first wakes protocol readers and prevents a
        // still-open connection from outliving the network resources that
        // shutdown releases.
        let registered_links = self
            .runtime
            .links
            .lock()
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for link in registered_links {
            link.close("daemon shutdown");
        }
        if let Err(error) = self
            .supervisor
            .shutdown(std::time::Duration::from_secs(
                self.config.runtime.shutdown_timeout_secs,
            ))
            .await
        {
            tracing::warn!(error = %error, "daemon shutdown timed out");
            state.write().await.status.last_shutdown_error = Some(error);
        }
        if self.network.lifecycle_hooks_active
            && let Some(commands) = &self.config.pre_down
            && let Err(error) = platform::run_lifecycle_hooks(
                commands.as_slice(),
                &self.config.tun.name,
                "pre_down",
            )
        {
            tracing::warn!(error = %error, "pre_down hook failed");
        }
        self.network.cleanup_until_complete().await;
        if let Some(error) = self.network.last_cleanup_error() {
            state.write().await.status.last_shutdown_error = Some(error.to_owned());
        }
        #[cfg(target_os = "linux")]
        drop(self.healthy_set.take());
    }
}

/// Whether the node imports routes, which implies the secure route data plane.
fn has_routes(c: &Config) -> bool {
    !c.route_imports().is_empty()
        || !c.domain_site_ids().is_empty()
        || !c.override_route_prefixes().is_empty()
        || c.direct
            .as_ref()
            .is_some_and(|direct| !direct.routes.is_empty())
}

fn has_egress_acl(c: &Config) -> bool {
    !c.allowed_routes.is_empty() || !c.allowed_local_ports.is_empty()
}

/// A transit-only relay must not create a competing TUN DATAGRAM reader. A
/// manually-pathed source still owns a TUN when it is an active dialer, while
/// route imports and exits always imply a local data plane.
fn owns_tun(c: &Config) -> bool {
    c.tun.enabled
        && (has_routes(c)
            || has_egress_acl(c)
            || c.direct.is_some()
            || (!c.connect_to.is_empty() && c.peers.values().any(|peer| !peer.paths.is_empty()))
            || c.peers.values().all(|peer| peer.paths.is_empty()))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity;
    use crate::test_support::wait_until;

    /// Netlink answers follow the *calling thread's* network namespace, while
    /// `/sys/class/net` and `/proc/net` keep showing the test process's
    /// original namespace. Privileged tests therefore observe interfaces,
    /// MTUs, and routes through rtnetlink only.
    #[cfg(target_os = "linux")]
    async fn netlink_handle() -> rtnetlink::Handle {
        let (connection, handle, _) =
            rtnetlink::new_connection().expect("netlink connection inside the test namespace");
        tokio::spawn(connection);
        handle
    }

    /// Look up one link by name, returning its ifindex and MTU.
    #[cfg(target_os = "linux")]
    async fn link_index_and_mtu(
        handle: &rtnetlink::Handle,
        name: &str,
    ) -> Option<(u32, Option<u32>)> {
        use futures_util::TryStreamExt;
        use rtnetlink::packet_route::link::LinkAttribute;
        let mut links = handle.link().get().match_name(name.to_owned()).execute();
        let link = links.try_next().await.ok()??;
        let mtu = link
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::Mtu(mtu) => Some(*mtu),
                _ => None,
            });
        Some((link.header.index, mtu))
    }

    /// Names of every non-loopback link in the test namespace.
    #[cfg(target_os = "linux")]
    async fn non_loopback_link_names(handle: &rtnetlink::Handle) -> Vec<String> {
        use futures_util::TryStreamExt;
        use rtnetlink::packet_route::link::LinkAttribute;
        let mut links = handle.link().get().execute();
        let mut names = Vec::new();
        while let Ok(Some(link)) = links.try_next().await {
            for attribute in &link.attributes {
                if let LinkAttribute::IfName(name) = attribute
                    && name.as_str() != "lo"
                {
                    names.push(name.clone());
                }
            }
        }
        names.sort_unstable();
        names
    }

    /// Whether the main routing table holds `prefix` via the given ifindex.
    #[cfg(target_os = "linux")]
    async fn main_table_route_via(
        handle: &rtnetlink::Handle,
        prefix: ipnet::IpNet,
        ifindex: u32,
    ) -> bool {
        use futures_util::TryStreamExt;
        use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute};
        let mut routes = handle
            .route()
            .get(rtnetlink::packet_route::route::RouteMessage::default())
            .execute();
        while let Ok(Some(route)) = routes.try_next().await {
            if route.header.table != 254 {
                continue;
            }
            let mut destination = None;
            let mut output = None;
            for attribute in &route.attributes {
                match attribute {
                    RouteAttribute::Destination(RouteAddress::Inet(address)) => {
                        destination = ipnet::IpNet::new(
                            std::net::IpAddr::V4(*address),
                            route.header.destination_prefix_length,
                        )
                        .ok();
                    }
                    RouteAttribute::Destination(RouteAddress::Inet6(address)) => {
                        destination = ipnet::IpNet::new(
                            std::net::IpAddr::V6(*address),
                            route.header.destination_prefix_length,
                        )
                        .ok();
                    }
                    RouteAttribute::Oif(index) => output = Some(*index),
                    _ => {}
                }
            }
            if destination == Some(prefix) && output == Some(ifindex) {
                return true;
            }
        }
        false
    }

    #[cfg(target_os = "linux")]
    async fn assert_interface_absent(name: &str) {
        let handle = netlink_handle().await;
        assert!(
            link_index_and_mtu(&handle, name).await.is_none(),
            "test interface {name} leaked after startup failure"
        );
    }

    /// Minimal daemon configuration with a generated identity, an ephemeral
    /// loopback listener, and the status socket inside a temporary directory.
    fn identity_config(socket_path: &std::path::Path) -> Config {
        let key = identity::generate();
        let mut config = crate::test_support::minimal_config();
        config.identity_key = Some(identity::encode_secret(&key));
        config.identity_key_path = None;
        config.listen = Some("quic://127.0.0.1:0".parse().unwrap());
        config.runtime.status_socket = Some(socket_path.display().to_string());
        config
    }

    /// A `pre_down` hook that records which daemon-owned resources still
    /// exist when it runs: the status socket (owned by a supervised worker)
    /// and the TUN (owned by the network resource ledger).
    #[cfg(target_os = "linux")]
    fn pre_down_probe(socket: &std::path::Path, record: &std::path::Path) -> String {
        format!(
            "{{ test -S {socket} && echo status-socket=present || echo status-socket=absent; \
             grep -q \"$TINECT_TUN:\" /proc/net/dev && echo tun=present || echo tun=absent; }} > {record}",
            socket = socket.display(),
            record = record.display(),
        )
    }

    #[tokio::test]
    async fn disabled_tun_runs_startup_and_shutdown_without_network_devices() {
        let directory = tempfile::tempdir().unwrap();
        let key = identity::generate();
        let mut config = crate::test_support::minimal_config();
        config.identity_key = Some(identity::encode_secret(&key));
        config.identity_key_path = None;
        config.listen = Some("quic://127.0.0.1:0".parse().unwrap());
        config.tun.enabled = false;
        config.runtime.status_socket =
            Some(directory.path().join("daemon.sock").display().to_string());
        // Lifecycle hooks belong to an owned TUN; a node without one never
        // runs them.
        let post_up = directory.path().join("post-up-ran");
        let pre_down = directory.path().join("pre-down-ran");
        config.post_up = Some(vec![format!("touch {}", post_up.display())].into());
        config.pre_down = Some(vec![format!("touch {}", pre_down.display())].into());

        up_loaded(config, false, async {}).await.unwrap();
        assert!(!post_up.exists());
        assert!(!pre_down.exists());
    }

    #[tokio::test]
    async fn disabled_tun_starts_optional_metrics_and_fake_ip_workers() {
        let directory = tempfile::tempdir().unwrap();
        let key = identity::generate();
        let mut config = crate::test_support::minimal_config();
        config.identity_key = Some(identity::encode_secret(&key));
        config.identity_key_path = None;
        config.listen = Some("quic://127.0.0.1:0".parse().unwrap());
        config.tun.enabled = false;
        config.runtime.status_socket =
            Some(directory.path().join("daemon.sock").display().to_string());
        config.runtime.metrics_listen = Some("127.0.0.1:0".parse().unwrap());
        config.fake_ip = Some(
            serde_yaml::from_str(
                "listen: 127.0.0.1:0\nupstream_dns: [1.1.1.1]\ndisable_ipv6: true",
            )
            .unwrap(),
        );

        up_loaded(
            config,
            false,
            tokio::time::sleep(std::time::Duration::from_millis(20)),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn startup_reports_identity_errors_before_network_setup() {
        let directory = tempfile::tempdir().unwrap();
        let mut invalid_identity = crate::test_support::minimal_config();
        invalid_identity.identity_key = Some("not-a-private-key".into());
        invalid_identity.identity_key_path = None;
        invalid_identity.tun.enabled = false;
        invalid_identity.runtime.status_socket =
            Some(directory.path().join("identity.sock").display().to_string());
        let identity_error = up_loaded(invalid_identity, false, async {})
            .await
            .unwrap_err();
        assert!(identity_error.to_string().contains("identity"));
    }

    #[tokio::test]
    async fn up_dry_run_prints_the_network_plan_without_network_work() {
        let directory = tempfile::tempdir().unwrap();
        let config_path = directory.path().join("config.yaml");
        std::fs::write(
            &config_path,
            "id: a\nidentity_key_path: unused\nlisten: quic://127.0.0.1:1\ntun: {name: tinea, addresses: [10.64.0.1/32]}\n",
        )
        .unwrap();
        up(config_path.clone(), true).await.unwrap();
        // A missing configuration file fails before any plan is built.
        assert!(
            up(directory.path().join("missing.yaml"), true)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn tun_startup_rejects_missing_address_before_device_creation() {
        let directory = tempfile::tempdir().unwrap();
        let key = identity::generate();
        let mut config = crate::test_support::minimal_config();
        config.identity_key = Some(identity::encode_secret(&key));
        config.identity_key_path = None;
        config.listen = Some("quic://127.0.0.1:0".parse().unwrap());
        config.tun.addresses.clear();
        config.runtime.status_socket =
            Some(directory.path().join("tun.sock").display().to_string());
        let error = up_loaded(config, false, async {}).await.unwrap_err();
        let message = error.to_string();
        if crate::platform::effective_uid() == 0 {
            assert!(message.contains("TUN requires an address"), "{message}");
        } else {
            assert!(
                message.contains("network changes require root privileges"),
                "{message}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_tun_lifecycle_configures_and_cleans_up_transit_only_node() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let key = identity::generate();
        let peer_key = identity::generate();
        let mut config = crate::test_support::minimal_config();
        config.identity_key = Some(identity::encode_secret(&key));
        config.identity_key_path = None;
        config.listen = Some("quic://127.0.0.1:0".parse().unwrap());
        config.managed_routes = false;
        config.tun.name = "tinectcov".into();
        config.runtime.status_socket =
            Some(directory.path().join("daemon.sock").display().to_string());
        config.peers.insert(
            "relay".into(),
            crate::config::Peer {
                allow_transit: Some(true),
                ..crate::test_support::peer(identity::encode_public(&peer_key.verifying_key()))
            },
        );

        up_loaded(
            config,
            false,
            tokio::time::sleep(std::time::Duration::from_millis(50)),
        )
        .await
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_secure_tun_lifecycle_starts_route_router_and_refreshers() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let key = identity::generate();
        let peer_key = identity::generate();
        let config_path = directory.path().join("config.yaml");
        std::fs::write(
            &config_path,
            format!(
                "id: a\nidentity_key_path: unused\nlisten: quic://127.0.0.1:0\ntun: {{name: tinectcv2, addresses: [10.64.0.1/32]}}\npeers:\n  exit:\n    public_key: {}\n    endpoints: []\n    allow_transit: true\n    routes:\n      - {{ip_cidr: 198.51.100.0/24, priority: 100}}\n",
                identity::encode_public(&peer_key.verifying_key())
            ),
        )
        .unwrap();
        let mut config = Config::load(&config_path).unwrap();
        config.identity_key = Some(identity::encode_secret(&key));
        config.identity_key_path = None;
        config.managed_routes = true;
        config.direct = Some(crate::config::DirectConfig {
            fallback: true,
            dscp: 46,
            fwmark: None,
            conntrack_zone: 32123,
            routes: Vec::new(),
        });
        config.post_up = Some(vec!["true".into()].into());
        config.pre_down = Some(vec!["true".into()].into());
        config.fake_ip = Some(
            serde_yaml::from_str(
                "listen: 127.0.0.1:0\nupstream_dns: [1.1.1.1]\ndisable_ipv6: true",
            )
            .unwrap(),
        );
        config.runtime.status_socket =
            Some(directory.path().join("daemon.sock").display().to_string());

        let mut no_fake_config = config.clone();
        no_fake_config.fake_ip = None;
        no_fake_config.direct = None;
        no_fake_config.tun.name = "tinectcv3".into();
        no_fake_config.runtime.status_socket = Some(
            directory
                .path()
                .join("daemon-no-fake.sock")
                .display()
                .to_string(),
        );
        up_loaded(
            no_fake_config,
            false,
            tokio::time::sleep(std::time::Duration::from_millis(50)),
        )
        .await
        .unwrap();

        up_loaded(
            config,
            false,
            tokio::time::sleep(std::time::Duration::from_millis(100)),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn metrics_listener_conflict_is_logged_without_failing_startup() {
        let directory = tempfile::tempdir().unwrap();
        // Hold the port so the metrics worker's bind fails inside the task;
        // the failure must be logged without failing the daemon itself.
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut config = identity_config(&directory.path().join("daemon.sock"));
        config.tun.enabled = false;
        let bind = blocker.local_addr().unwrap();
        config.runtime.metrics_listen = Some(bind);
        let runtime = Runtime::new(config.clone()).unwrap();
        let error = status::serve_metrics_until_cancelled(
            bind,
            runtime.state.clone(),
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);

        up_loaded(
            config,
            false,
            tokio::time::sleep(std::time::Duration::from_millis(50)),
        )
        .await
        .unwrap();
        drop(blocker);
    }

    #[tokio::test]
    async fn status_socket_refusal_fails_startup_and_preserves_the_original_file() {
        let directory = tempfile::tempdir().unwrap();
        let socket_path = directory.path().join("daemon.sock");
        // A pre-existing regular file makes startup fail before Link or host
        // network setup. Cleanup must not delete the file it refused to own.
        std::fs::write(&socket_path, "not a socket").unwrap();
        let mut config = identity_config(&socket_path);
        config.tun.enabled = false;
        let runtime = Runtime::new(config.clone()).unwrap();
        let error = status::serve_until_cancelled(
            &socket_path,
            runtime.state.clone(),
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);

        let error = up_loaded(config, false, async {}).await.unwrap_err();
        assert!(error.to_string().contains("binding status socket"));
        assert_eq!(
            std::fs::read_to_string(&socket_path).unwrap(),
            "not a socket"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_nft_healthy_set_opens_and_releases_with_disabled_tun() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let mut config = identity_config(&directory.path().join("daemon.sock"));
        config.tun.enabled = false;
        config.nft_healthy_set = Some(
            crate::config::NftHealthySetConfig {
                prefix: Some("tinectcov:healthy".into()),
                destroy_set: true,
                destroy_table: true,
                ..Default::default()
            }
            .targets()
            .unwrap(),
        );

        up_loaded(
            config,
            false,
            tokio::time::sleep(std::time::Duration::from_millis(20)),
        )
        .await
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_path_only_peer_does_not_own_tun() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let peer_key = identity::generate();
        let mut config = identity_config(&directory.path().join("daemon.sock"));
        // The TUN stays enabled, but a manually-pathed peer without local
        // routes, egress ACL, direct fallback, or dial targets means the
        // node must not claim the TUN data plane at all.
        config.peers.insert(
            "exit".into(),
            crate::config::Peer {
                paths: vec![crate::config::ConfiguredPath {
                    path: vec!["a".into(), "exit".into()],
                    override_routes: Vec::new(),
                    override_upstream_dns: None,
                }],
                ..crate::test_support::peer(identity::encode_public(&peer_key.verifying_key()))
            },
        );

        up_loaded(
            config,
            false,
            tokio::time::sleep(std::time::Duration::from_millis(50)),
        )
        .await
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_direct_fallback_rejects_zero_conntrack_zone_and_rolls_back() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let mut config = identity_config(&directory.path().join("daemon.sock"));
        config.tun.name = "tinectcvz".into();
        config.direct = Some(crate::config::DirectConfig {
            fallback: true,
            dscp: 46,
            fwmark: None,
            conntrack_zone: 0,
            routes: Vec::new(),
        });

        let error = up_loaded(config, false, async {}).await.unwrap_err();
        assert!(error.to_string().contains("conntrack zone"), "{error}");
        assert_interface_absent("tinectcvz").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_fake_ip_bind_conflict_rolls_back() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        // Hold the FakeIP listen port so the bind fails after the TUN and
        // the secure router were already started, exercising the rollback.
        let blocker = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = blocker.local_addr().unwrap().port();
        let mut config = identity_config(&directory.path().join("daemon.sock"));
        config.tun.name = "tinectcvf".into();
        config.direct = Some(crate::config::DirectConfig {
            fallback: true,
            dscp: 46,
            fwmark: None,
            conntrack_zone: 32126,
            routes: Vec::new(),
        });
        config.fake_ip = Some(
            serde_yaml::from_str(&format!(
                "listen: 127.0.0.1:{port}\nupstream_dns: [1.1.1.1]\ndisable_ipv6: true"
            ))
            .unwrap(),
        );

        let error = up_loaded(config, false, async {}).await.unwrap_err();
        assert!(error.to_string().contains("FakeIP DNS listener"), "{error}");
        assert_interface_absent("tinectcvf").await;
        drop(blocker);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_post_up_failure_runs_pre_down_and_rolls_back() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let mut config = identity_config(&directory.path().join("daemon.sock"));
        config.tun.name = "tinectcvh".into();
        config.direct = Some(crate::config::DirectConfig {
            fallback: true,
            dscp: 46,
            fwmark: None,
            conntrack_zone: 32127,
            routes: Vec::new(),
        });
        // A failing post_up hook must attempt pre_down and then roll back
        // every network resource installed so far. The rollback is the normal
        // stop path, so pre_down runs at the same point as at shutdown: after
        // supervised workers stop and before network resources are released.
        config.post_up = Some(vec!["false".into()].into());
        let record = directory.path().join("pre-down");
        config.pre_down = Some(
            vec![
                pre_down_probe(&directory.path().join("daemon.sock"), &record),
                "false".into(),
            ]
            .into(),
        );

        let error = up_loaded(config, false, async {}).await.unwrap_err();
        assert!(error.to_string().contains("post_up"), "{error}");
        assert_eq!(
            std::fs::read_to_string(&record).unwrap(),
            "status-socket=absent\ntun=present\n"
        );
        assert_interface_absent("tinectcvh").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_shutdown_runs_pre_down_after_workers_and_before_network_release() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("daemon.sock");
        let mut config = identity_config(&socket);
        config.tun.name = "tinectcvd".into();
        // A transit-capable peer keeps the TUN local-only, so startup does
        // not wait for an authenticated Link.
        config.peers.insert(
            "relay".into(),
            crate::config::Peer {
                allow_transit: Some(true),
                ..crate::test_support::peer(identity::encode_public(
                    &identity::generate().verifying_key(),
                ))
            },
        );
        config.post_up = Some(vec!["true".into()].into());
        let record = directory.path().join("pre-down");
        config.pre_down = Some(vec![pre_down_probe(&socket, &record)].into());

        up_loaded(
            config,
            false,
            tokio::time::sleep(std::time::Duration::from_millis(50)),
        )
        .await
        .unwrap();
        // Supervised workers (here the status socket server) have stopped,
        // while the TUN is still owned until network cleanup.
        assert_eq!(
            std::fs::read_to_string(&record).unwrap(),
            "status-socket=absent\ntun=present\n"
        );
        assert_interface_absent("tinectcvd").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_exit_acl_without_ip_forwarding_rolls_back() {
        // A fresh namespace has forwarding disabled, so the exit-network
        // preflight rejects the configuration after the TUN is up.
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let mut config = identity_config(&directory.path().join("daemon.sock"));
        config.tun.name = "tinectcve".into();
        config.allowed_routes.push(crate::config::AllowedRoute {
            allow: vec!["0.0.0.0/0".parse().unwrap()],
            deny: Vec::new(),
            r#for: crate::config::RouteSourceSelector::Keyword("any_known".into()),
        });
        // Startup fails before the hook stage, so neither hook runs.
        let post_up = directory.path().join("post-up-ran");
        let pre_down = directory.path().join("pre-down-ran");
        config.post_up = Some(vec![format!("touch {}", post_up.display())].into());
        config.pre_down = Some(vec![format!("touch {}", pre_down.display())].into());

        let error = up_loaded(config, false, async {}).await.unwrap_err();
        assert!(
            error.to_string().contains("net.ipv4.ip_forward")
                || error.to_string().contains("net.ipv6.conf.all.forwarding"),
            "{error}"
        );
        assert!(!post_up.exists());
        assert!(!pre_down.exists());
        assert_interface_absent("tinectcve").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_exit_lifecycle_logs_pre_down_failure_at_shutdown() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        // The forwarded-exit preflight reads per-namespace sysctls; enable
        // them only inside the isolated namespace so the host is untouched.
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
        std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut config = identity_config(&directory.path().join("daemon.sock"));
        config.tun.name = "tinectcvx".into();
        config.allowed_routes.push(crate::config::AllowedRoute {
            allow: vec!["0.0.0.0/0".parse().unwrap()],
            deny: Vec::new(),
            r#for: crate::config::RouteSourceSelector::Keyword("any_known".into()),
        });
        config.post_up = Some(vec!["true".into()].into());
        // A failing pre_down hook at shutdown must only be logged; the
        // daemon still shuts down cleanly and releases owned resources.
        config.pre_down = Some(vec!["false".into()].into());

        up_loaded(
            config,
            false,
            tokio::time::sleep(std::time::Duration::from_millis(50)),
        )
        .await
        .unwrap();
    }

    /// Query the management socket for one circuit's health; `None` means the
    /// socket is not up yet or the destination has no circuit entry.
    #[cfg(target_os = "linux")]
    async fn circuit_active_and_healthy(
        socket: &std::path::Path,
        destination: &str,
    ) -> Option<bool> {
        let bytes = status::request(socket, status::ManagementOpcode::Status)
            .await
            .ok()?;
        let status = status::decode_status(&bytes).ok()?;
        Some(status.circuits.iter().any(|circuit| {
            circuit.destination == destination && circuit.healthy && !circuit.active_path.is_empty()
        }))
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_allocated_tun_name_direct_domain_route_and_healthy_set_lifecycle() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let key = identity::generate();
        let peer_key = identity::generate();
        std::fs::write(directory.path().join("domains.txt"), "target.test\n").unwrap();
        let post_up_record = directory.path().join("post-up-tun-name");
        let config_path = directory.path().join("config.yaml");
        std::fs::write(
            &config_path,
            format!(
                "id: a\nidentity_key_path: unused\nlisten: quic://127.0.0.1:0\ntun: {{name: \"\", addresses: [10.64.0.1/32]}}\nruntime:\n  status_socket: {}\nfake_ip:\n  listen: 127.0.0.1:15399\n  upstream_dns: [1.1.1.1]\n  disable_ipv6: true\nnft_healthy_set:\n  prefix: tincovapp:healthy\n  destroy_set: true\n  destroy_table: true\ndirect:\n  fallback: false\n  dscp: 46\n  conntrack_zone: 32130\n  routes:\n    - {{site_set: ./domains.txt, priority: 100}}\npeers:\n  exit:\n    public_key: {}\n    endpoints: []\n    routes:\n      - {{ip_cidr: 198.51.100.0/24, priority: 100}}\npost_up:\n  - printf %s \"$TINECT_TUN\" > {}\npre_down:\n  - 'true'\n",
                directory.path().join("daemon.sock").display(),
                identity::encode_public(&peer_key.verifying_key()),
                post_up_record.display(),
            ),
        )
        .unwrap();
        let mut config = Config::load(&config_path).unwrap();
        config.identity_key = Some(identity::encode_secret(&key));
        config.identity_key_path = None;
        // With no links there are no route bindings, so the refresh loop's
        // only MTU input is the initial capacity minus the FakeIP envelope
        // reserved for the healthy direct domain route.
        let expected_mtu = initial_tun_mtu(&config)
            .saturating_sub(u16::try_from(crate::fake_ip::max_fake_ip_envelope_len(true)).unwrap());

        let shutdown = Arc::new(tokio::sync::Notify::new());
        let mut daemons = {
            let shutdown = shutdown.clone();
            vec![tokio::spawn(up_loaded(config, false, async move {
                shutdown.notified().await;
            }))]
        };

        // An empty configured name lets the kernel allocate the TUN name; the
        // daemon must persist it before hooks, routes, and firewalls use it.
        let netlink = netlink_handle().await;
        wait_daemon_condition(
            &mut daemons,
            || async { !non_loopback_link_names(&netlink).await.is_empty() },
            std::time::Duration::from_secs(10),
            "the daemon to create a kernel-named TUN device",
        )
        .await;
        let names = non_loopback_link_names(&netlink).await;
        let [tun_name] = names.as_slice() else {
            panic!("expected exactly one daemon TUN device, found {names:?}");
        };
        let tun_name = tun_name.clone();
        wait_daemon_condition(
            &mut daemons,
            || async { post_up_record.exists() },
            std::time::Duration::from_secs(10),
            "the post_up hook to run with the allocated TUN name",
        )
        .await;
        assert_eq!(
            std::fs::read_to_string(&post_up_record).unwrap(),
            tun_name,
            "post_up must observe the kernel-allocated TUN name"
        );
        // The configured overlay address is live on the namespace stack.
        std::net::UdpSocket::bind("10.64.0.1:0").unwrap();
        let tun_index = link_index_and_mtu(&netlink, &tun_name)
            .await
            .expect("the daemon TUN link exists")
            .0;
        wait_daemon_condition(
            &mut daemons,
            || async {
                main_table_route_via(&netlink, "198.51.100.0/24".parse().unwrap(), tun_index).await
            },
            std::time::Duration::from_secs(10),
            "managed overlay routes to point at the TUN device",
        )
        .await;
        let mtu_probe = tun_name.clone();
        wait_daemon_condition(
            &mut daemons,
            || async {
                link_index_and_mtu(&netlink, &mtu_probe).await
                    == Some((tun_index, Some(u32::from(expected_mtu))))
            },
            std::time::Duration::from_secs(15),
            "the route refresher to reserve the FakeIP envelope from the TUN MTU",
        )
        .await;
        // A packet toward the unreachable route import has no healthy
        // candidate: the dataplane rejects it and files a packet-driven
        // circuit ensure request for the configured destination.
        let sender = std::net::UdpSocket::bind("10.64.0.1:0").unwrap();
        for _ in 0..3 {
            sender.send_to(b"ensure", "198.51.100.1:9").unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        shutdown.notify_one();
        for daemon in daemons {
            daemon.await.unwrap().unwrap();
        }
        assert_interface_absent(&tun_name).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_two_node_circuits_drive_route_refresh_and_link_attach() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let key_a = identity::generate();
        let key_b = identity::generate();
        let port_a = unused_udp_port();
        let port_b = unused_udp_port();
        let socket_a = directory.path().join("a.sock");
        let socket_b = directory.path().join("b.sock");

        // One load helper per node keeps the two YAML documents explicit;
        // routes and path proofs must load through Config::load so site-set
        // interning and validation run exactly as in production.
        let load_node = |path: &std::path::Path, key: &ed25519_dalek::SigningKey| {
            let mut config = Config::load(path).unwrap();
            config.identity_key = Some(identity::encode_secret(key));
            config.identity_key_path = None;
            config
        };
        let path_a = directory.path().join("a.yaml");
        std::fs::write(
            &path_a,
            format!(
                "id: a\naccept_connections: true\nidentity_key_path: unused\nlisten: quic://127.0.0.1:{port_a}\ntun: {{name: tincova, addresses: [10.64.0.1/32]}}\nruntime:\n  status_socket: {}\nlink_health:\n  keepalive_secs: 1\npeers:\n  b:\n    public_key: {}\n    endpoints: [quic://127.0.0.1:{port_b}]\n    routes:\n      - {{ip_cidr: 10.64.0.2/32, priority: 100}}\n    paths:\n      - {{path: [a, b]}}\nconnect_to: [b]\n",
                socket_a.display(),
                identity::encode_public(&key_b.verifying_key()),
            ),
        )
        .unwrap();
        let config_a = load_node(&path_a, &key_a);
        let path_b = directory.path().join("b.yaml");
        std::fs::write(
            &path_b,
            format!(
                "id: b\naccept_connections: true\nidentity_key_path: unused\nlisten: quic://127.0.0.1:{port_b}\ntun: {{name: tincovb, addresses: [10.64.0.2/32]}}\nruntime:\n  status_socket: {}\nlink_health:\n  keepalive_secs: 1\npeers:\n  a:\n    public_key: {}\n    endpoints: [quic://127.0.0.1:{port_a}]\n    routes:\n      - {{ip_cidr: 10.64.0.1/32, priority: 100}}\n    paths:\n      - {{path: [b, a]}}\n",
                socket_b.display(),
                identity::encode_public(&key_a.verifying_key()),
            ),
        )
        .unwrap();
        let config_b = load_node(&path_b, &key_b);

        let shutdown_a = Arc::new(tokio::sync::Notify::new());
        let shutdown_b = Arc::new(tokio::sync::Notify::new());
        let mut daemons = vec![
            tokio::spawn(up_loaded(config_a, false, {
                let shutdown = shutdown_a.clone();
                async move {
                    shutdown.notified().await;
                }
            })),
            tokio::spawn(up_loaded(config_b, false, {
                let shutdown = shutdown_b.clone();
                async move {
                    shutdown.notified().await;
                }
            })),
        ];

        // A live signed circuit on each side gives the route refresher a real
        // binding with an MTU budget and a connected link to attach.
        wait_daemon_condition(
            &mut daemons,
            || async { circuit_active_and_healthy(&socket_a, "b").await == Some(true) },
            std::time::Duration::from_secs(30),
            "node a to hold a healthy circuit to b",
        )
        .await;
        wait_daemon_condition(
            &mut daemons,
            || async { circuit_active_and_healthy(&socket_b, "a").await == Some(true) },
            std::time::Duration::from_secs(30),
            "node b to hold a healthy circuit to a",
        )
        .await;
        let netlink = netlink_handle().await;
        for (tun_name, peer_prefix) in [("tincova", "10.64.0.2/32"), ("tincovb", "10.64.0.1/32")] {
            let (index, _) = link_index_and_mtu(&netlink, tun_name)
                .await
                .unwrap_or_else(|| panic!("daemon TUN {tun_name} must exist"));
            assert!(
                main_table_route_via(&netlink, peer_prefix.parse().unwrap(), index).await,
                "managed overlay route {peer_prefix} must point at {tun_name}"
            );
        }

        shutdown_a.notify_one();
        shutdown_b.notify_one();
        for daemon in daemons {
            daemon.await.unwrap().unwrap();
        }
        assert_interface_absent("tincova").await;
        assert_interface_absent("tincovb").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_unrouted_tun_bridges_over_first_authenticated_link() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let key_a = identity::generate();
        let key_b = identity::generate();
        let port_b = unused_udp_port();
        let socket_a = directory.path().join("a.sock");
        let socket_b = directory.path().join("b.sock");

        // Neither node imports routes or filters egress, so both take the
        // legacy un-routed plane: wait for the first authenticated link, then
        // bridge the local TUN onto it.
        let mut config_b = identity_config(&socket_b);
        config_b.id = "b".into();
        config_b.allow_transit = false;
        config_b.identity_key = Some(identity::encode_secret(&key_b));
        config_b.listen = Some(format!("quic://127.0.0.1:{port_b}").parse().unwrap());
        config_b.tun.name = "tincovlb".into();
        config_b.tun.addresses = vec!["10.64.66.2/32".parse().unwrap()];
        config_b.peers.insert(
            "a".into(),
            peer_entry(identity::encode_public(&key_a.verifying_key()), Vec::new()),
        );

        let mut config_a = identity_config(&socket_a);
        config_a.allow_transit = false;
        config_a.identity_key = Some(identity::encode_secret(&key_a));
        config_a.tun.name = "tincovla".into();
        config_a.tun.addresses = vec!["10.64.66.1/32".parse().unwrap()];
        config_a.peers.insert(
            "b".into(),
            peer_entry(
                identity::encode_public(&key_b.verifying_key()),
                vec![format!("quic://127.0.0.1:{port_b}")],
            ),
        );
        // Outbound dialing is driven by connect_to; endpoints alone only
        // authorize the peer.
        config_a.connect_to = vec!["b".into()];

        let shutdown_a = Arc::new(tokio::sync::Notify::new());
        let shutdown_b = Arc::new(tokio::sync::Notify::new());
        let mut daemons = vec![
            tokio::spawn(up_loaded(config_a, false, {
                let shutdown = shutdown_a.clone();
                async move {
                    shutdown.notified().await;
                }
            })),
            tokio::spawn(up_loaded(config_b, false, {
                let shutdown = shutdown_b.clone();
                async move {
                    shutdown.notified().await;
                }
            })),
        ];

        wait_daemon_condition(
            &mut daemons,
            || async { peer_link_healthy(&socket_a, "b").await == Some(true) },
            std::time::Duration::from_secs(15),
            "node a to register a healthy link to b",
        )
        .await;
        wait_daemon_condition(
            &mut daemons,
            || async { peer_link_healthy(&socket_b, "a").await == Some(true) },
            std::time::Duration::from_secs(15),
            "node b to register a healthy link to a",
        )
        .await;
        let netlink = netlink_handle().await;
        assert!(link_index_and_mtu(&netlink, "tincovla").await.is_some());
        assert!(link_index_and_mtu(&netlink, "tincovlb").await.is_some());

        shutdown_a.notify_one();
        shutdown_b.notify_one();
        for daemon in daemons {
            daemon.await.unwrap().unwrap();
        }
        assert_interface_absent("tincovla").await;
        assert_interface_absent("tincovlb").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_unrouted_tun_without_peers_warns_after_bounded_link_wait() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        // No routes, egress rules, direct fallback, or peers: the node owns
        // the TUN, waits the bounded peer window, logs that the un-routed
        // data plane has no authenticated peer, and keeps serving.
        let mut config = identity_config(&directory.path().join("daemon.sock"));
        config.allow_transit = false;
        config.tun.name = "tincovd".into();

        let shutdown = Arc::new(tokio::sync::Notify::new());
        let mut daemons = {
            let shutdown = shutdown.clone();
            vec![tokio::spawn(up_loaded(config, false, async move {
                shutdown.notified().await;
            }))]
        };
        let netlink = netlink_handle().await;
        wait_daemon_condition(
            &mut daemons,
            || async { link_index_and_mtu(&netlink, "tincovd").await.is_some() },
            std::time::Duration::from_secs(10),
            "the daemon to create its TUN device before waiting for a peer",
        )
        .await;

        // The startup peer wait is bounded at ten seconds; the notify permit
        // is retained, so the daemon shuts down as soon as startup completes.
        shutdown.notify_one();
        for daemon in daemons {
            daemon.await.unwrap().unwrap();
        }
        assert_interface_absent("tincovd").await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn privileged_duplicate_tun_address_rolls_back_after_device_creation() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let mut config = identity_config(&directory.path().join("daemon.sock"));
        config.tun.name = "tincovdup".into();
        // The first address is assigned at device creation; re-adding it as a
        // secondary address fails with EEXIST after the TUN already exists,
        // exercising the startup rollback of the created device.
        config.tun.addresses = vec![
            "10.64.0.1/32".parse().unwrap(),
            "10.64.0.1/32".parse().unwrap(),
        ];

        assert!(up_loaded(config, false, async {}).await.is_err());
        assert_interface_absent("tincovdup").await;
    }

    /// Reserve a loopback UDP port that nothing listens on.
    fn unused_udp_port() -> u16 {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn peer_entry(public_key: String, endpoints: Vec<String>) -> crate::config::Peer {
        crate::config::Peer {
            endpoints: endpoints
                .iter()
                .map(|url| crate::config::CarrierEndpoint::parse(url, "endpoint").unwrap())
                .collect(),
            ..crate::test_support::peer(public_key)
        }
    }

    /// Poll `condition` like `wait_until`, but surface a daemon's startup
    /// error immediately instead of reporting a bare timeout when the daemon
    /// task exits before the condition holds.
    #[cfg(target_os = "linux")]
    async fn wait_daemon_condition<F, Fut>(
        daemons: &mut [tokio::task::JoinHandle<Result<()>>],
        mut condition: F,
        timeout: std::time::Duration,
        description: &str,
    ) where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let deadline = std::time::Instant::now() + timeout;
        while !condition().await {
            if let Some(finished) = daemons.iter_mut().find(|daemon| daemon.is_finished()) {
                let outcome = finished.await.expect("daemon task panicked");
                panic!("daemon exited while waiting for {description}: {outcome:?}");
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {description}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// Query the management socket for one peer's link health; `None` means
    /// the socket is not up yet or the peer has no link entry.
    async fn peer_link_healthy(socket: &std::path::Path, peer: &str) -> Option<bool> {
        let bytes = status::request(socket, status::ManagementOpcode::Status)
            .await
            .ok()?;
        status::decode_status(&bytes)
            .ok()?
            .links
            .into_iter()
            .find(|link| link.peer == peer)
            .map(|link| link.healthy)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_signal_resolves_on_sigterm() {
        // Registering a guard stream first installs Tokio's process-wide
        // SIGTERM handler, so the signals sent below are caught and broadcast
        // to every registered listener instead of killing the test process.
        let mut guard = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("installing SIGTERM guard");
        let waiter = tokio::spawn(shutdown_signal());
        tokio::pin!(waiter);
        // Resend until the waiter has registered its own stream and observes
        // the broadcast; the installed handler keeps every send harmless.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
            match tokio::time::timeout(std::time::Duration::from_millis(100), &mut waiter).await {
                Ok(result) => {
                    result.expect("shutdown_signal task panicked");
                    break;
                }
                Err(_) => assert!(
                    std::time::Instant::now() < deadline,
                    "shutdown_signal did not resolve on SIGTERM"
                ),
            }
        }
        // The guard was registered before the first send, so it must have
        // observed at least one broadcast, proving the handler caught the
        // signal rather than the process dying by default disposition.
        tokio::time::timeout(std::time::Duration::from_secs(1), guard.recv())
            .await
            .expect("guard missed the SIGTERM broadcast")
            .expect("guard stream closed unexpectedly");
    }

    #[tokio::test]
    async fn shutdown_join_timeout_is_logged_without_failing_the_daemon() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = identity_config(&directory.path().join("daemon.sock"));
        config.tun.enabled = false;
        // A zero join budget makes the supervisor's shutdown wait time out
        // while workers are still winding down; the overrun must be logged
        // and recorded without failing the daemon's shutdown path.
        config.runtime.shutdown_timeout_secs = 0;
        up_loaded(
            config,
            false,
            tokio::time::sleep(std::time::Duration::from_millis(50)),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_closes_registered_links_before_joining_tasks() {
        let directory = tempfile::tempdir().unwrap();
        let key_a = identity::generate();
        let key_b = identity::generate();
        let port_b = unused_udp_port();

        let mut config_b = identity_config(&directory.path().join("b.sock"));
        config_b.id = "b".into();
        config_b.identity_key = Some(identity::encode_secret(&key_b));
        config_b.tun.enabled = false;
        config_b.listen = Some(format!("quic://127.0.0.1:{port_b}").parse().unwrap());
        config_b.peers.insert(
            "a".into(),
            peer_entry(identity::encode_public(&key_a.verifying_key()), Vec::new()),
        );

        let mut config_a = identity_config(&directory.path().join("a.sock"));
        config_a.id = "a".into();
        config_a.identity_key = Some(identity::encode_secret(&key_a));
        config_a.tun.enabled = false;
        config_a.peers.insert(
            "b".into(),
            peer_entry(
                identity::encode_public(&key_b.verifying_key()),
                vec![format!("quic://127.0.0.1:{port_b}")],
            ),
        );
        config_a.connect_to = vec!["b".into()];

        let socket_a = directory.path().join("a.sock");
        let socket_b = directory.path().join("b.sock");
        let shutdown_a = Arc::new(tokio::sync::Notify::new());
        let shutdown_b = Arc::new(tokio::sync::Notify::new());
        let daemon_a = {
            let shutdown = shutdown_a.clone();
            tokio::spawn(up_loaded(config_a, false, async move {
                shutdown.notified().await;
            }))
        };
        let daemon_b = {
            let shutdown = shutdown_b.clone();
            tokio::spawn(up_loaded(config_b, false, async move {
                shutdown.notified().await;
            }))
        };

        // Both sides must register an authenticated, healthy link first so
        // the shutdown below has a real Link to close.
        wait_until(
            || async { peer_link_healthy(&socket_a, "b").await == Some(true) },
            std::time::Duration::from_secs(15),
            "node a to register a healthy link to b",
        )
        .await;
        wait_until(
            || async { peer_link_healthy(&socket_b, "a").await == Some(true) },
            std::time::Duration::from_secs(15),
            "node b to register a healthy link to a",
        )
        .await;

        shutdown_a.notify_one();
        daemon_a.await.unwrap().unwrap();
        // Closing registered links during shutdown must be observable by the
        // peer: b's link to a goes away or turns unhealthy without waiting
        // for keepalive expiry.
        wait_until(
            || async { peer_link_healthy(&socket_b, "a").await != Some(true) },
            std::time::Duration::from_secs(15),
            "node b to observe the closed link to a",
        )
        .await;

        shutdown_b.notify_one();
        daemon_b.await.unwrap().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dry_run_up_renders_the_linux_plan_without_starting_network_io() {
        let config = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/client.yaml");
        up(config, true).await.unwrap();
    }
}
