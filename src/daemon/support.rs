//! Small, deterministic helpers shared by daemon workers.
//!
//! Keeping these helpers next to the daemon modules makes their dependencies
//! explicit.  They are deliberately not a second runtime or service layer:
//! the functions only translate validated configuration and current Link
//! state into values needed by workers.

#[cfg(target_os = "linux")]
use crate::dataplane::RouteSnapshot;
use crate::{
    carrier::Link, config::Config, daemon::runtime::LinkRegistry, dataplane, dns::DnsResolver,
    identity::NodeId, status::DaemonState,
};
use anyhow::Result;
#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

pub(crate) const MAX_TOPOLOGY_SYNC_MESSAGE: usize = u16::MAX as usize + 3;
pub(crate) const MAX_TOPOLOGY_SNAPSHOT_CHUNKS: usize = 256;
pub(crate) const MAX_TOPOLOGY_SNAPSHOT_BYTES: usize = crate::topology::MAX_TOPOLOGY_SNAPSHOT_BYTES;
pub(crate) const MAX_TOPOLOGY_SNAPSHOT_LSAS: usize = 65_536;
pub(crate) const MAX_TOPOLOGY_SNAPSHOT_NEIGHBORS: usize = 262_144;
pub(crate) const TOPOLOGY_ACK_SEND_TIMEOUT: Duration = Duration::from_secs(1);
pub(crate) const MAX_TOPOLOGY_ACK_SEND_ATTEMPTS: u8 = 3;
pub(crate) const MAX_TOPOLOGY_SNAPSHOT_RECOVERY_ATTEMPTS: u8 = 3;
pub(crate) const RECENT_COMPLETED_TOPOLOGY_SNAPSHOTS: usize = 16;
pub(crate) const RECENT_SUPERSEDED_TOPOLOGY_SNAPSHOTS: usize = 16;

pub(crate) fn topology_snapshot_reassembly_timeout() -> Duration {
    crate::timing::active().topology_snapshot_reassembly_timeout
}

pub(crate) fn topology_snapshot_ack_timeout() -> Duration {
    crate::timing::active().topology_snapshot_ack_timeout
}

pub(crate) fn min_topology_snapshot_request_interval() -> Duration {
    crate::timing::active().min_topology_snapshot_request_interval
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(target_os = "linux")]
pub(crate) fn healthy_route_prefixes(
    snapshot: &RouteSnapshot,
    fake_ip: Option<&crate::fake_ip::FakeIpRuntime>,
) -> HashSet<ipnet::IpNet> {
    let mut prefixes = snapshot.healthy_prefixes().collect::<HashSet<_>>();
    if snapshot.has_healthy_domain_binding()
        && let Some(runtime) = fake_ip
    {
        prefixes.extend(runtime.fake_prefixes());
    }
    prefixes
}

pub(crate) fn physical_idle_deadline(idle_timeout: Duration, keepalive: Duration) -> Duration {
    idle_timeout.saturating_add(keepalive)
}

pub(crate) fn link_inner_mtu(link: &Link) -> u16 {
    link.confirmed_user_ip_capacity()
        .map(|(mtu, _)| mtu)
        .unwrap_or(crate::mtu::user_ip_capacity_from_physical_with_fec(
            crate::mtu::INITIAL_QUIC_DATAGRAM_SIZE,
            link.fec_enabled(),
        ) as u16)
}

/// A TUN starts at the smallest capacity that an asynchronously established
/// carrier can provide.  Later route bindings may raise the effective path
/// capacity, but startup must never inject an oversized packet.
pub(crate) fn initial_tun_mtu(c: &Config) -> u16 {
    initial_user_ip_limit_with_fec(
        c.has_bare_carrier(),
        c.has_full_quic_carrier(),
        c.fec_possible(),
    )
    .min(c.tun.mtu)
}

pub(crate) fn initial_user_ip_limit_with_fec(
    has_bare_carrier: bool,
    has_full_quic_carrier: bool,
    fec_enabled: bool,
) -> u16 {
    let bare_limit = crate::mtu::user_ip_capacity_from_physical_with_fec(
        crate::mtu::INITIAL_BARE_PHYSICAL_SIZE,
        fec_enabled,
    );
    let full_quic_limit = crate::mtu::user_ip_capacity_from_physical_with_fec(
        crate::mtu::INITIAL_QUIC_DATAGRAM_SIZE,
        fec_enabled,
    );
    (match (has_bare_carrier, has_full_quic_carrier) {
        (true, true) => bare_limit.min(full_quic_limit),
        (true, false) => bare_limit,
        (false, true) | (false, false) => full_quic_limit,
    }) as u16
}

pub(crate) fn wire_identity(c: &Config, name: &str) -> Option<NodeId> {
    if name == c.id {
        c.local_identity().ok()
    } else {
        c.peer_identity(name)
    }
}

/// Resolves a wire identity for operator-facing output only.  This mapping is
/// local configuration and is never used for routing or authorization.
pub(crate) fn observable_name(c: &Config, identity: &NodeId) -> Option<String> {
    c.peer_name_by_identity(identity)
        .map(str::to_owned)
        .or_else(|| (c.local_identity().ok().as_ref() == Some(identity)).then(|| c.id.clone()))
}

pub(crate) fn observable_node_names(c: &Config) -> HashMap<NodeId, String> {
    let mut names = c
        .peers
        .keys()
        .filter_map(|name| {
            c.peer_identity(name)
                .map(|identity| (identity, name.clone()))
        })
        .collect::<HashMap<_, _>>();
    if let Ok(identity) = c.local_identity() {
        names.insert(identity, c.id.clone());
    }
    names
}

pub(crate) fn display_path(c: &Config, path: &[NodeId]) -> String {
    path.iter()
        .map(|identity| observable_name(c, identity).unwrap_or_else(|| identity.to_string()))
        .collect::<Vec<_>>()
        .join("->")
}

pub(crate) fn wire_paths(c: &Config) -> BTreeMap<NodeId, Vec<Vec<NodeId>>> {
    c.peers
        .iter()
        .filter(|(_, peer)| !peer.paths.is_empty())
        .filter_map(|(destination, peer)| {
            Some((
                wire_identity(c, destination)?,
                peer.paths
                    .iter()
                    .map(|configured| {
                        configured
                            .path
                            .iter()
                            .filter_map(|name| wire_identity(c, name))
                            .collect()
                    })
                    .collect(),
            ))
        })
        .collect()
}

pub(crate) async fn resolve_quic_endpoint(
    url: &str,
    dns: &DnsResolver,
) -> Result<Vec<std::net::SocketAddr>> {
    let endpoint = crate::config::CarrierEndpoint::parse(url, "endpoint")?;
    dns.resolve_socket_addrs(&endpoint.address).await
}

pub(crate) async fn collect_underlay_endpoints(
    c: &Config,
    dns: &DnsResolver,
) -> Vec<std::net::IpAddr> {
    let endpoints = c
        .peers
        .values()
        .flat_map(|peer| peer.endpoints.iter().cloned())
        .collect::<Vec<_>>();
    let mut tasks = tokio::task::JoinSet::new();
    for endpoint in endpoints {
        let dns = dns.clone();
        tasks.spawn(async move { resolve_quic_endpoint(&endpoint, &dns).await });
    }
    let mut result = Vec::new();
    while let Some(resolved) = tasks.join_next().await {
        if let Ok(Ok(addresses)) = resolved {
            result.extend(addresses.into_iter().map(|address| address.ip()));
        }
    }
    result.sort_unstable();
    result.dedup();
    result
}

pub(crate) async fn mark_link(
    state: &tokio::sync::RwLock<DaemonState>,
    peer: &str,
    healthy: bool,
    error: Option<String>,
) {
    if let Some(link) = state
        .write()
        .await
        .status
        .links
        .iter_mut()
        .find(|link| link.peer == peer)
    {
        link.healthy = healthy;
        link.last_error = error;
    }
}

pub(crate) async fn mark_current_link(
    state: &tokio::sync::RwLock<DaemonState>,
    links: &LinkRegistry,
    peer: &str,
    instance: u64,
    healthy: bool,
    error: Option<String>,
    opens: &dataplane::CircuitOpenManager,
) {
    let current = links.lock().get(peer).cloned();
    if current
        .as_ref()
        .is_some_and(|current| current.instance() != instance)
    {
        tracing::debug!(%peer, instance, "discarding stale link health event");
        return;
    }
    if let Some(current) = current {
        let was_healthy = current.is_healthy();
        current.set_healthy(healthy);
        let effective_healthy = current.is_healthy();
        let changed = was_healthy != effective_healthy;
        mark_link(state, peer, effective_healthy, error).await;
        if changed {
            opens.request_reconcile();
        }
        return;
    }
    mark_link(state, peer, healthy, error).await;
}

pub(crate) async fn mark_unbound_link(
    state: &tokio::sync::RwLock<DaemonState>,
    links: &LinkRegistry,
    peer: &str,
    error: Option<String>,
) {
    if links.lock().contains_key(peer) {
        tracing::debug!(%peer, "discarding link-attempt failure for a currently registered Link");
        return;
    }
    mark_link(state, peer, false, error).await;
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::{
        control_handler::registered_link_by_instance, link_helpers::remove_link_if_current,
        runtime::Runtime,
    };
    use crate::{identity, observability::Observability, status};
    use std::sync::Arc;

    #[test]
    fn physical_idle_deadline_allows_in_flight_keepalive_to_be_received() {
        assert_eq!(
            physical_idle_deadline(
                std::time::Duration::from_secs(35),
                std::time::Duration::from_secs(10),
            ),
            std::time::Duration::from_secs(45)
        );
    }

    #[test]
    fn initial_tun_mtu_uses_the_minimum_of_mixed_carrier_floors() {
        assert_eq!(initial_user_ip_limit_with_fec(true, false, false), 1130);
        assert_eq!(initial_user_ip_limit_with_fec(false, true, false), 1096);
        assert_eq!(initial_user_ip_limit_with_fec(true, true, false), 1096);
        assert!(initial_user_ip_limit_with_fec(true, true, true) < 1096);
        let mut config = crate::test_support::minimal_config();
        config.tun.mtu = 1000;
        assert_eq!(initial_tun_mtu(&config), 1000);
    }

    #[test]
    fn operator_identity_helpers_preserve_wire_paths_and_fallback_names() {
        let mut config = crate::test_support::minimal_config();
        let local_key = identity::generate();
        let peer_key = identity::generate();
        config.identity_key = Some(identity::encode_secret(&local_key));
        config.identity_key_path = None;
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
        let local_identity = config.local_identity().unwrap();
        let peer_identity = config.peer_identity("exit").unwrap();
        assert_eq!(wire_identity(&config, "a"), Some(local_identity));
        assert_eq!(wire_identity(&config, "exit"), Some(peer_identity));
        assert_eq!(wire_identity(&config, "unknown"), None);
        assert_eq!(observable_name(&config, &local_identity), Some("a".into()));
        assert_eq!(
            observable_name(&config, &peer_identity),
            Some("exit".into())
        );
        assert_eq!(
            observable_name(&config, &crate::test_support::node("unknown")),
            None
        );
        assert_eq!(
            display_path(&config, &[local_identity, peer_identity]),
            "a->exit"
        );
        let names = observable_node_names(&config);
        assert_eq!(names.get(&local_identity), Some(&"a".to_owned()));
        assert_eq!(names.get(&peer_identity), Some(&"exit".to_owned()));
        let paths = wire_paths(&config);
        assert_eq!(
            paths[&peer_identity],
            vec![vec![local_identity, peer_identity]]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn healthy_route_prefixes_include_direct_prefixes_without_fake_ip() {
        let snapshot = dataplane::RouteSnapshot::new(Vec::new(), Vec::new())
            .with_direct_routes(vec![("192.0.2.0/24".parse().unwrap(), 100)], Vec::new());
        assert_eq!(
            healthy_route_prefixes(&snapshot, None),
            HashSet::from(["192.0.2.0/24".parse().unwrap()])
        );
    }

    #[tokio::test]
    async fn link_status_helpers_ignore_unbound_and_stale_events() {
        let config = crate::test_support::minimal_config();
        let state = Arc::new(tokio::sync::RwLock::new(
            crate::daemon::runtime::initial_daemon_state(&config, Arc::new(Observability::new(0))),
        ));
        state.write().await.status.links.push(status::LinkStatus {
            peer: "exit".into(),
            peer_identity: "identity".into(),
            healthy: true,
            last_error: None,
            metrics: None,
        });
        let links = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let opens = dataplane::CircuitOpenManager::default();
        mark_link(&state, "exit", false, Some("down".into())).await;
        mark_current_link(&state, &links, "exit", 99, true, None, &opens).await;
        mark_unbound_link(&state, &links, "exit", Some("unbound".into())).await;
        remove_link_if_current(&links, &state, "exit", 99, &opens).await;
        assert!(!state.read().await.status.links[0].healthy);
        assert_eq!(
            state.read().await.status.links[0].last_error.as_deref(),
            Some("unbound")
        );
        assert!(registered_link_by_instance(&links, 99).is_none());
    }

    #[tokio::test]
    async fn endpoint_resolution_rejects_invalid_schemes_before_dns() {
        let config = crate::test_support::minimal_config();
        let runtime = Runtime::new(config.clone()).unwrap();
        assert!(
            resolve_quic_endpoint("not-a-carrier://127.0.0.1:1", &runtime.dns)
                .await
                .is_err()
        );
        assert!(
            collect_underlay_endpoints(&config, &runtime.dns)
                .await
                .is_empty()
        );
    }
}
