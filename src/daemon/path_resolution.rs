//! Topology-backed path and capacity proof resolution for circuit workers.

use super::support::{link_inner_mtu, unix_now};
use crate::{
    carrier,
    config::Config,
    identity::{NodeDirectory, NodeId},
    topology::Topology,
};
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct PathEvidence {
    pub(crate) capacity_vector: crate::reconcile::CapacityVector,
    pub(crate) proof_valid_until: Option<u64>,
}

/// Resolve capacity and proof from one topology snapshot and one timestamp.
///
/// Circuit reconciliation and route publication both need these two facts to
/// describe the same topology generation. Keeping them together also avoids
/// taking two read locks for every candidate path.
pub(crate) async fn path_evidence(
    path: &[NodeId],
    link: &carrier::Link,
    topology: &Arc<tokio::sync::RwLock<Topology>>,
) -> Option<PathEvidence> {
    let first_capacity = link_inner_mtu(link);
    let first_generation = link
        .confirmed_user_ip_capacity()
        .map_or(0, |(_, generation)| generation);
    let mut edges = Vec::with_capacity(path.len().saturating_sub(1));
    if let Some(first_hop) = path.get(1) {
        edges.push(crate::reconcile::CapacityEdge {
            from: path[0],
            to: *first_hop,
            capacity: first_capacity,
            generation: first_generation,
        });
    }
    let now = unix_now();
    let snapshot = topology.read().await;
    let mut proof_valid_until = Some(u64::MAX);
    for edge in path.windows(2).skip(1) {
        let (capacity, generation) =
            snapshot.link_inner_mtu_with_generation(&edge[0], &edge[1], now)?;
        edges.push(crate::reconcile::CapacityEdge {
            from: edge[0],
            to: edge[1],
            capacity,
            generation,
        });
        proof_valid_until = proof_valid_until.and_then(|valid_until| {
            snapshot
                .link_proof_valid_until(&edge[0], &edge[1], now)
                .map(|expires_at| valid_until.min(expires_at))
        });
    }
    Some(PathEvidence {
        capacity_vector: crate::reconcile::CapacityVector { edges },
        proof_valid_until,
    })
}

pub(crate) async fn path_proof_valid_until(
    path: &[NodeId],
    topology: &Arc<tokio::sync::RwLock<Topology>>,
) -> Option<u64> {
    let snapshot = topology.read().await;
    let now = unix_now();
    path.windows(2)
        .skip(1)
        .try_fold(u64::MAX, |valid_until, edge| {
            snapshot
                .link_proof_valid_until(&edge[0], &edge[1], now)
                .map(|expires_at| valid_until.min(expires_at))
        })
}

pub(crate) async fn resolve_paths(
    config: &Config,
    directory: &NodeDirectory,
    destination: &str,
    topology: &Arc<tokio::sync::RwLock<Topology>>,
) -> Vec<Vec<NodeId>> {
    if let Some(peer) = config.peers.get(destination)
        && !peer.paths.is_empty()
    {
        return peer
            .paths
            .iter()
            .filter(|configured| configured.path.len() >= 2)
            .map(|configured| {
                configured
                    .path
                    .iter()
                    .filter_map(|name| directory.identity(name))
                    .collect()
            })
            .collect();
    }
    let policy = config
        .path_policies
        .get(destination)
        .map(|policy| policy.resolve(|name| directory.identity(name)))
        .unwrap_or_default();
    let local = directory.local();
    let Some(destination) = directory.identity(destination) else {
        return Vec::new();
    };
    topology
        .read()
        .await
        .best_path(&local, &destination, &policy, unix_now())
        .map(|path| path.nodes)
        .into_iter()
        .collect()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity;
    use crate::test_support::{directory, link_pair, node};
    use crate::topology::LinkMetric;

    fn lsa_for(
        origin_key: &ed25519_dalek::SigningKey,
        node: NodeId,
        inner_mtu: u16,
        expires_at: u64,
    ) -> crate::topology::LinkStateAdvertisement {
        crate::topology::LinkStateAdvertisement::new(
            identity::NodeId::of(&origin_key.verifying_key()),
            origin_key,
            1,
            expires_at,
            vec![LinkMetric {
                node,
                cost: 1,
                inner_mtu,
            }],
        )
    }

    fn config_with_identity() -> Config {
        let mut config = crate::test_support::minimal_config();
        let key = identity::generate();
        config.identity_key = Some(identity::encode_secret(&key));
        config.identity_key_path = None;
        let peer_key = identity::generate();
        config.peers.insert(
            "exit".into(),
            crate::config::Peer {
                paths: vec![
                    crate::config::ConfiguredPath {
                        path: vec!["a".into()],
                        override_routes: Vec::new(),
                        override_upstream_dns: None,
                    },
                    crate::config::ConfiguredPath {
                        path: vec!["a".into(), "exit".into()],
                        override_routes: Vec::new(),
                        override_upstream_dns: None,
                    },
                ],
                ..crate::test_support::peer(identity::encode_public(&peer_key.verifying_key()))
            },
        );
        config
    }

    #[tokio::test]
    async fn manual_paths_filter_short_paths_and_translate_names_to_wire_ids() {
        let config = config_with_identity();
        let topology = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        let paths = resolve_paths(&config, &directory(&config), "exit", &topology).await;
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].len(), 2);
        assert_eq!(paths[0][0], directory(&config).local());
        assert_eq!(paths[0][1], config.peer_identity("exit").unwrap());
    }

    #[tokio::test]
    async fn resolution_never_rereads_the_identity_key_file() {
        let temp = tempfile::tempdir().unwrap();
        let key_path = temp.path().join("node.key");
        let key = identity::generate();
        identity::save_secret(&key_path, &key).unwrap();
        let mut config = config_with_identity();
        config.identity_key = None;
        config.identity_key_path = Some(key_path.to_string_lossy().into_owned());
        let directory = config.node_directory(&config.load_identity().unwrap().verifying_key());
        // A key file that disappears after startup must not change paths.
        std::fs::remove_file(&key_path).unwrap();
        let topology = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        let paths = resolve_paths(&config, &directory, "exit", &topology).await;
        assert_eq!(
            paths,
            vec![vec![
                NodeId::of(&key.verifying_key()),
                config.peer_identity("exit").unwrap()
            ]]
        );
    }

    #[tokio::test]
    async fn unknown_destination_and_empty_topology_have_no_path() {
        let config = config_with_identity();
        let topology = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        assert!(
            resolve_paths(&config, &directory(&config), "missing", &topology)
                .await
                .is_empty()
        );
        let mut config = config;
        config.peers.get_mut("exit").unwrap().paths.clear();
        assert!(
            resolve_paths(&config, &directory(&config), "exit", &topology)
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn automatic_paths_honor_wire_identity_and_policy_constraints() {
        let mut config = config_with_identity();
        let local_key =
            identity::decode_secret(config.identity_key.as_ref().unwrap().expose()).unwrap();
        let relay_key = identity::generate();
        let exit_key = identity::decode_public(&config.peers["exit"].public_key).unwrap();
        let relay = identity::NodeId::of(&relay_key.verifying_key());
        let exit = identity::NodeId::of(&exit_key);
        config.peers.insert(
            "relay".into(),
            crate::config::Peer {
                allow_transit: Some(true),
                allow_relay: Some(true),
                ..crate::test_support::peer(identity::encode_public(&relay_key.verifying_key()))
            },
        );
        config.peers.get_mut("exit").unwrap().paths.clear();
        config.path_policies.insert(
            "exit".into(),
            crate::topology::PathConstraint {
                prefer_via: vec!["relay".into(), "unknown-name".into()],
                require_via: vec!["relay".into()],
                avoid: vec!["unknown-name".into()],
                max_hops: Some(4),
            },
        );
        let local = directory(&config).local();
        let topology = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        let now = unix_now();
        topology
            .write()
            .await
            .apply(
                crate::topology::LinkStateAdvertisement::new(
                    local,
                    &local_key,
                    1,
                    now + 60,
                    vec![crate::topology::LinkMetric {
                        node: relay,
                        cost: 1,
                        inner_mtu: 1200,
                    }],
                ),
                now,
            )
            .unwrap();
        topology
            .write()
            .await
            .apply(
                crate::topology::LinkStateAdvertisement::new(
                    relay,
                    &relay_key,
                    1,
                    now + 60,
                    vec![crate::topology::LinkMetric {
                        node: exit,
                        cost: 1,
                        inner_mtu: 1100,
                    }],
                ),
                now,
            )
            .unwrap();

        let paths = resolve_paths(&config, &directory(&config), "exit", &topology).await;
        assert_eq!(paths, vec![vec![local, relay, exit]]);
    }

    #[tokio::test]
    async fn path_evidence_resolves_downstream_edges_and_proof_from_topology() {
        let pair = link_pair().await;
        let topology = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        let now = unix_now();
        let relay_key = identity::generate();
        let relay = identity::NodeId::of(&relay_key.verifying_key());
        let exit = NodeId::from_bytes([0x11; 16]);
        let expires_at = now + 60;
        topology
            .write()
            .await
            .apply(lsa_for(&relay_key, exit, 1100, expires_at), now)
            .unwrap();
        let path = vec![node("local"), relay, exit];

        let evidence = path_evidence(&path, &pair.server_link, &topology)
            .await
            .expect("topology-backed evidence");
        assert_eq!(evidence.capacity_vector.edges.len(), 2);
        assert_eq!(evidence.capacity_vector.edges[0].from, node("local"));
        assert_eq!(evidence.capacity_vector.edges[0].to, relay);
        assert_eq!(evidence.capacity_vector.edges[1].from, relay);
        assert_eq!(evidence.capacity_vector.edges[1].capacity, 1100);
        assert_eq!(evidence.proof_valid_until, Some(expires_at));

        // A missing downstream edge invalidates the whole evidence.
        let empty = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        assert!(
            path_evidence(&path, &pair.server_link, &empty)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn path_proof_valid_until_folds_edge_expiries() {
        let topology = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        let now = unix_now();
        let a = NodeId::from_bytes([0xaa; 16]);
        let relay_key = identity::generate();
        let relay = identity::NodeId::of(&relay_key.verifying_key());
        let exit = NodeId::from_bytes([0xbb; 16]);
        let expires_at = now + 90;
        topology
            .write()
            .await
            .apply(lsa_for(&relay_key, exit, 1100, expires_at), now)
            .unwrap();

        // Paths with fewer than three hops have no downstream edge to fold.
        assert_eq!(
            path_proof_valid_until(&[a, relay], &topology).await,
            Some(u64::MAX)
        );
        assert_eq!(
            path_proof_valid_until(std::slice::from_ref(&a), &topology).await,
            Some(u64::MAX)
        );
        // The relay -> exit proof expires with the advertisement.
        assert_eq!(
            path_proof_valid_until(&[a, relay, exit], &topology).await,
            Some(expires_at)
        );
        // A missing downstream edge has no proof at all.
        let empty = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        assert_eq!(
            path_proof_valid_until(&[a, relay, exit], &empty).await,
            None
        );
    }
}
