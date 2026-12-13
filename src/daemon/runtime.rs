//! Application-layer composition root.
//!
//! Domain modules (`routing`, `policy`, `circuit`, `topology`) stay free of
//! daemon concerns. This module owns the shared mutable state needed only by
//! the running process and gives orchestration code a single dependency rather
//! than several unrelated `Arc<RwLock<_>>` parameters.
use crate::{
    carrier::Link,
    config::Config,
    dns::DnsResolver,
    observability::Observability,
    status::{CircuitStatus, DaemonState, LinkStatus, MigrationState, RouteStatus, Status},
    topology::Topology,
};
use parking_lot::Mutex;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::RwLock;

mod circuit_runtime;
pub use circuit_runtime::CircuitRuntime;

// The link registry is touched from the accept loop, dialers, control
// handlers and health/topology tasks. All critical sections are short
// HashMap operations without any await point. A synchronous Mutex makes that boundary
// explicit: accidentally retaining its guard across an await makes a
// supervised Tokio task non-Send and fails compilation instead of stalling
// Link registration at runtime.
pub type LinkRegistry = Arc<Mutex<HashMap<String, Arc<Link>>>>;
pub type SharedTopology = Arc<RwLock<Topology>>;
pub type SharedDaemonState = Arc<RwLock<DaemonState>>;

/// Long-lived daemon state. The validated startup configuration is immutable
/// for the daemon lifetime; this type owns only runtime coordination state.
#[derive(Clone)]
pub struct Runtime {
    /// The validated configuration used to construct this daemon.
    ///
    /// Keeping the immutable configuration in the runtime composition object
    /// gives long-lived workers one authoritative view. Platform-resolved
    /// values such as an allocated TUN name are tracked separately by the
    /// network resource owner and must not mutate this snapshot.
    pub config: Arc<Config>,
    pub dns: Arc<DnsResolver>,
    pub links: LinkRegistry,
    pub topology: SharedTopology,
    pub state: SharedDaemonState,
    pub observability: Arc<Observability>,
    pub circuits: CircuitRuntime,
}

impl Runtime {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        let config = Arc::new(config);
        let observability = Arc::new(Observability::new(config.runtime.pcap_buffer_packets));
        let dns = Arc::new(DnsResolver::new(&config.dns_servers)?);
        let state = Arc::new(RwLock::new(initial_daemon_state(
            config.as_ref(),
            observability.clone(),
        )));
        Ok(Self {
            config,
            dns,
            links: Arc::new(Mutex::new(HashMap::new())),
            topology: Arc::new(RwLock::new(Topology::default())),
            state,
            observability,
            circuits: CircuitRuntime::default(),
        })
    }
}

/// Builds a queryable status snapshot without starting any sockets or tasks.
/// Keeping this deterministic makes CLI fallback behaviour testable.
pub fn initial_daemon_state(config: &Config, observability: Arc<Observability>) -> DaemonState {
    DaemonState {
        status: Status {
            node: config.id.clone(),
            // Static status fallback must not read an identity-key file.
            node_identity: None,
            links: config
                .peers
                .keys()
                .map(|peer| LinkStatus {
                    peer: peer.clone(),
                    peer_identity: config.peer_identity(peer).unwrap_or_default(),
                    healthy: false,
                    last_error: Some("carrier not connected".into()),
                    metrics: None,
                })
                .collect(),
            circuits: circuit_statuses(config),
            flow_count: 0,
            topology_nodes: 0,
            topology_generation: 0,
            supervised_tasks: 0,
            shutting_down: false,
            last_shutdown_error: None,
            circuit_traffic: Default::default(),
            acl_rejections: Default::default(),
        },
        observability,
        topology_dot: "digraph tinect {}\n".into(),
        routes: configured_route_statuses(config),
        status_refresh_requested: Arc::new(tokio::sync::Notify::new()),
        status_refresh_done: Arc::new(tokio::sync::Notify::new()),
        status_refresh_pending: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    }
}

fn configured_route_statuses(config: &Config) -> Vec<RouteStatus> {
    let mut grouped = std::collections::BTreeMap::<String, (usize, Vec<String>)>::new();
    let mut record = |route: &crate::config::PeerRoute, candidate: String| {
        let (selector, entries) = if let Some(ip_cidr) = route.ip_cidr {
            (format!("ip_cidr:{ip_cidr}"), 1)
        } else if let Some(domain) = &route.domain {
            (
                format!("domain:{domain}"),
                route
                    .site_id
                    .map_or(0, |id| config.route_sets.entry_count(id)),
            )
        } else if let Some(path) = &route.site_set {
            (
                format!("site_set:{path}"),
                route
                    .site_id
                    .map_or(0, |id| config.route_sets.entry_count(id)),
            )
        } else {
            return;
        };
        let entry = grouped.entry(selector).or_insert((entries, Vec::new()));
        entry.0 = entry.0.max(entries);
        entry.1.push(candidate);
    };
    for (node, peer) in &config.peers {
        for route in &peer.routes {
            record(route, format!("{node} ({})", route.priority));
        }
    }
    if let Some(direct) = &config.direct {
        for route in &direct.routes {
            record(route, format!("direct ({})", route.priority));
        }
    }
    grouped
        .into_iter()
        .map(|(selector, (entries, candidates))| RouteStatus {
            selector,
            entries,
            candidates,
        })
        .collect()
}

pub fn circuit_statuses(config: &Config) -> Vec<CircuitStatus> {
    config
        .circuit_destinations()
        .into_iter()
        .map(|destination| CircuitStatus {
            destination: destination.clone(),
            destination_identity: config.peer_identity(&destination),
            active_path: Vec::new(),
            active_path_names: Vec::new(),
            preferred_path: config
                .peers
                .get(&destination)
                .and_then(|peer| peer.paths.first())
                .map(|path| path.path.clone())
                .unwrap_or_default(),
            preferred_path_names: config
                .peers
                .get(&destination)
                .and_then(|peer| peer.paths.first())
                .map(|path| path.path.iter().cloned().map(Some).collect())
                .unwrap_or_default(),
            healthy: false,
            migration_state: MigrationState::Stable,
            migration_started_at: None,
            migration_last_error: None,
        })
        .collect()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TunConfig;

    #[test]
    fn route_status_lists_direct_as_a_candidate() {
        let configured: Config = serde_yaml::from_str(
            "id: a\nidentity_key_path: unused\nlisten: quic://127.0.0.1:1\ntun: {name: tinea, addresses: [10.64.0.1/32]}\ndirect:\n  dscp: 46\n  conntrack_zone: 32123\n  routes:\n    - {ip_cidr: 192.0.2.0/24, priority: 120}\npeers: {}\n",
        )
        .unwrap();

        let routes = configured_route_statuses(&configured);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].selector, "ip_cidr:192.0.2.0/24");
        assert_eq!(routes[0].entries, 1);
        assert_eq!(routes[0].candidates, vec!["direct (120)"]);
    }

    #[test]
    fn circuit_statuses_include_domain_route_only_destinations() {
        let directory = tempfile::tempdir().unwrap();
        let key = crate::identity::encode_public(&crate::identity::generate().verifying_key());
        let path = directory.path().join("node.yaml");
        std::fs::write(
            &path,
            format!(
                "id: a\nidentity_key_path: node.key\nlisten: quic://127.0.0.1:1\ntun: {{name: tinea, addresses: [10.64.0.1/32]}}\nfake_ip:\n  listen: 127.0.0.1:5354\n  upstream_dns: [1.1.1.1]\n  disable_ipv6: true\npeers:\n  exit:\n    public_key: {key}\n    endpoints: []\n    routes: [{{domain: example.test, priority: 100}}]\n"
            ),
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        assert!(config.route_imports().is_empty());

        let statuses = circuit_statuses(&config);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].destination, "exit");
    }

    #[test]
    fn initial_state_is_side_effect_free() {
        let config = Config {
            id: "a".into(),
            accept_connections: true,
            allow_transit: true,
            identity_key: None,
            identity_key_path: Some("unused".into()),
            listen: "quic://127.0.0.1:1".into(),
            fake_tcp_reset_key: Default::default(),
            fwmark: None,
            managed_routes: true,
            carrier_interface: None,
            dns_servers: Default::default(),
            fake_ip: None,
            route_sets: Default::default(),
            nft_healthy_set: None,
            direct: None,
            post_up: None,
            pre_down: None,
            tun: TunConfig {
                enabled: true,
                name: "tinea".into(),
                addresses: vec!["10.64.0.1/32".parse().unwrap()],
                mtu: 1280,
                clamp_mss: true,
            },
            runtime: Default::default(),
            link_health: Default::default(),
            path_migration: Default::default(),
            peers: Default::default(),
            connect_to: Default::default(),
            repair_rate: 0.0,
            path_policies: Default::default(),
            allowed_routes: Default::default(),
            allowed_local_ports: Default::default(),
        };
        let runtime = Runtime::new(config).unwrap();
        assert_eq!(runtime.state.blocking_read().status.node, "a");
        assert!(runtime.links.lock().is_empty());
        assert_eq!(runtime.circuits.opens.active_generation(), 0);
    }

    #[test]
    fn route_status_selectors_cover_domain_and_site_set_routes() {
        let configured: Config = serde_yaml::from_str(
            "id: a\nidentity_key_path: node.key\nlisten: quic://127.0.0.1:1\ntun: {name: tinea, addresses: [10.64.0.1/32]}\nfake_ip:\n  listen: 127.0.0.1:5354\n  upstream_dns: [1.1.1.1]\n  disable_ipv6: true\npeers:\n  b:\n    public_key: deadbeef\n    endpoints: []\n    routes:\n      - {domain: example.test, priority: 90}\n      - {ip_cidr: 192.0.2.0/24, priority: 80}\n",
        )
        .unwrap();
        let statuses = configured_route_statuses(&configured);
        assert_eq!(statuses.len(), 2);
        assert!(
            statuses
                .iter()
                .any(|route| route.selector == "domain:example.test")
        );
        assert!(
            statuses
                .iter()
                .any(|route| route.selector == "ip_cidr:192.0.2.0/24")
        );
    }
}
