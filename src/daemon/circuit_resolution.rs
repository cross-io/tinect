//! Read-only circuit resolution used by the circuit reconciler.
//!
//! This module turns the immutable configuration plus a point-in-time link and
//! topology view into a desired circuit state.  It deliberately does not send
//! control frames or mutate `CircuitOpenManager`; the reconciler applies the
//! resulting decision in a separate step.

use super::path_resolution::{path_evidence, path_proof_valid_until, resolve_paths};
use super::support::unix_now;
use crate::{
    carrier,
    config::Config,
    daemon::runtime::{LinkRegistry, SharedTopology},
    identity::NodeDirectory,
};
use std::sync::Arc;

pub(crate) async fn active_path_proof_valid_until(
    active: &crate::circuit::lease::ActiveCircuit,
    links: &LinkRegistry,
    topology: &SharedTopology,
) -> Option<u64> {
    let first_hop = active.path.get(1)?;
    let first_link_valid = links
        .by_instance(active.link_instance)
        .is_some_and(|link| link.peer_identity == *first_hop);
    if !first_link_valid {
        return None;
    }
    path_proof_valid_until(&active.path, topology).await
}

pub(crate) async fn active_path_has_valid_proof(
    active: &crate::circuit::lease::ActiveCircuit,
    links: &LinkRegistry,
    topology: &SharedTopology,
) -> bool {
    active_path_proof_valid_until(active, links, topology)
        .await
        .is_some()
}

fn resolved_active_path(
    destination: &str,
    active: &crate::circuit::lease::ActiveCircuit,
    proof_valid_until: u64,
) -> crate::reconcile::ResolvedPath {
    let verified_inner_mtu = active.capacity_vector.capacity().unwrap_or_else(|| {
        active
            .send_budget
            .load(std::sync::atomic::Ordering::Acquire) as u16
    });
    crate::reconcile::ResolvedPath {
        destination: destination.to_owned(),
        ordered_path: active.path.clone(),
        first_hop_link_instance: active.link_instance,
        candidate_rank: usize::MAX,
        verified_inner_mtu,
        capacity_vector: active.capacity_vector.clone(),
        proof_valid_until,
    }
}

#[derive(Clone)]
pub(crate) struct ResolvedCandidate {
    pub path: crate::reconcile::ResolvedPath,
    pub link: Arc<carrier::Link>,
}

pub(crate) struct DestinationResolution {
    /// All ready candidates in configured priority order. `preferred` remains
    /// the first item because migration/status semantics refer to it even
    /// while a lower-priority path temporarily carries traffic.
    pub candidates: Vec<ResolvedCandidate>,
    pub preferred: Option<ResolvedCandidate>,
    pub desired: crate::reconcile::DesiredResolution,
}

/// The point-in-time configuration, Link and topology view one resolution
/// observes.
#[derive(Clone, Copy)]
pub(crate) struct ResolutionView<'a> {
    pub config: &'a Config,
    pub directory: &'a NodeDirectory,
    pub links: &'a LinkRegistry,
    pub topology: &'a SharedTopology,
}

impl ResolutionView<'_> {
    /// Resolve every ready candidate once, including the exact Link instance,
    /// proof expiry and capacity vector used by OPEN and route publication.
    /// Consumers must not independently reconstruct these facts from raw
    /// paths.
    async fn resolve_candidates(&self, destination: &str) -> Vec<ResolvedCandidate> {
        let paths = resolve_paths(self.config, self.directory, destination, self.topology).await;
        let connected = self.links.entries();
        let mut candidates = Vec::new();
        for (candidate_rank, path) in paths.into_iter().enumerate() {
            let Some(next_hop) = path.get(1) else {
                continue;
            };
            let Some(link) = connected
                .iter()
                .find(|entry| entry.link.peer_identity == *next_hop && entry.sync.is_ready())
                .map(|entry| entry.link.clone())
            else {
                continue;
            };
            let Some(evidence) = path_evidence(&path, &link, self.topology).await else {
                continue;
            };
            let Some(proof_valid_until) = evidence.proof_valid_until else {
                continue;
            };
            let capacity_vector = evidence.capacity_vector;
            let Some(verified_inner_mtu) = capacity_vector.capacity() else {
                continue;
            };
            if verified_inner_mtu > 0 {
                candidates.push(ResolvedCandidate {
                    path: crate::reconcile::ResolvedPath {
                        destination: destination.to_owned(),
                        ordered_path: path,
                        first_hop_link_instance: link.instance(),
                        candidate_rank,
                        verified_inner_mtu,
                        capacity_vector,
                        proof_valid_until,
                    },
                    link,
                });
            }
        }
        candidates
    }

    pub(crate) async fn resolve_destination(
        &self,
        destination: &str,
        active: Option<&crate::circuit::lease::ActiveCircuit>,
        config_generation: u64,
        resolution_generation: u64,
    ) -> DestinationResolution {
        let candidates = self.resolve_candidates(destination).await;
        let preferred = candidates.first().cloned();
        let desired = if let Some(candidate) = preferred.as_ref() {
            crate::reconcile::DesiredResolution {
                generation: resolution_generation,
                config_generation,
                path: Some(candidate.path.clone()),
                availability: crate::reconcile::Availability::Ready,
                resolved_at: std::time::SystemTime::now(),
            }
        } else if let Some(active) = active {
            if let Some(proof_valid_until) =
                active_path_proof_valid_until(active, self.links, self.topology).await
            {
                crate::reconcile::DesiredResolution {
                    generation: resolution_generation,
                    config_generation,
                    path: Some(resolved_active_path(destination, active, proof_valid_until)),
                    availability: crate::reconcile::Availability::ProofStale {
                        valid_until: proof_valid_until,
                    },
                    resolved_at: std::time::SystemTime::now(),
                }
            } else {
                crate::reconcile::DesiredResolution {
                    generation: resolution_generation,
                    config_generation,
                    path: None,
                    availability: crate::reconcile::Availability::HardRevoked {
                        generation: resolution_generation,
                        reason: "active path proof expired or was removed".into(),
                    },
                    resolved_at: std::time::SystemTime::now(),
                }
            }
        } else {
            crate::reconcile::DesiredResolution {
                generation: resolution_generation,
                config_generation,
                path: None,
                availability: crate::reconcile::Availability::TemporarilyUnavailable {
                    reason: "no ready candidate".into(),
                    retry_at: unix_now().saturating_add(1),
                },
                resolved_at: std::time::SystemTime::now(),
            }
        };
        DestinationResolution {
            candidates,
            preferred,
            desired,
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::identity::{self, NodeId};
    use crate::test_support::{directory, link_pair, node};
    use crate::topology::Topology;
    use ed25519_dalek::SigningKey;

    pub(crate) fn active_circuit(
        path: Vec<NodeId>,
        link_instance: u64,
    ) -> crate::circuit::lease::ActiveCircuit {
        crate::circuit::lease::ActiveCircuit {
            circuit_id: crate::circuit::CircuitId([1; 16]),
            data_key: chacha20poly1305::Key::from([2; 32]),
            link_instance,
            renewal_counter: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            path,
            route_overrides: Vec::new(),
            circuit_ceiling: 1200,
            configured_inner_mtu: 1200,
            capacity_vector: crate::reconcile::CapacityVector::default(),
            config_generation: 0,
            lease_epoch: 1,
            send_gate: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            send_budget: Arc::new(std::sync::atomic::AtomicUsize::new(900)),
        }
    }

    /// A config whose local identity resolves and whose "exit" peer is backed
    /// by `client_key` (so its wire identity equals the server link's
    /// `peer_identity`), with optional manual paths.
    pub(crate) fn config_with_client_peer(
        client_key: &SigningKey,
        manual_paths: Vec<Vec<&str>>,
    ) -> Config {
        let mut config = crate::test_support::minimal_config();
        config.identity_key = Some(identity::encode_secret(&identity::generate()));
        config.identity_key_path = None;
        config.peers.insert(
            "exit".into(),
            crate::config::Peer {
                paths: manual_paths
                    .into_iter()
                    .map(|path| crate::config::ConfiguredPath {
                        path: path.into_iter().map(str::to_owned).collect(),
                        override_routes: Vec::new(),
                        override_upstream_dns: None,
                    })
                    .collect(),
                ..crate::test_support::peer(identity::encode_public(&client_key.verifying_key()))
            },
        );
        config
    }

    #[test]
    fn resolved_active_path_uses_capacity_or_send_budget_and_marks_it_as_active() {
        let active = crate::circuit::lease::ActiveCircuit {
            circuit_id: crate::circuit::CircuitId([1; 16]),
            data_key: chacha20poly1305::Key::from([2; 32]),
            link_instance: 7,
            renewal_counter: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            path: vec![node("source"), node("relay"), node("exit")],
            route_overrides: Vec::new(),
            circuit_ceiling: 1200,
            configured_inner_mtu: 1200,
            capacity_vector: crate::reconcile::CapacityVector {
                edges: vec![crate::reconcile::CapacityEdge {
                    from: node("source"),
                    to: node("relay"),
                    capacity: 1100,
                    generation: 1,
                }],
            },
            config_generation: 0,
            lease_epoch: 1,
            send_gate: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            send_budget: Arc::new(std::sync::atomic::AtomicUsize::new(900)),
        };
        let resolved = resolved_active_path("exit", &active, 123);
        assert_eq!(resolved.destination, "exit");
        assert_eq!(resolved.verified_inner_mtu, 1100);
        assert_eq!(resolved.candidate_rank, usize::MAX);
        assert_eq!(resolved.proof_valid_until, 123);
    }

    #[tokio::test]
    async fn empty_resolution_is_temporarily_unavailable_without_an_active_lease() {
        let config = crate::test_support::minimal_config();
        let links = LinkRegistry::default();
        let topology = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        let result = ResolutionView {
            config: &config,
            directory: &directory(&config),
            links: &links,
            topology: &topology,
        }
        .resolve_destination("missing", None, 4, 9)
        .await;
        assert!(result.candidates.is_empty());
        assert!(result.preferred.is_none());
        assert!(matches!(
            result.desired.availability,
            crate::reconcile::Availability::TemporarilyUnavailable { .. }
        ));
    }

    #[tokio::test]
    async fn active_path_proof_requires_the_exact_registered_first_hop_link() {
        let pair = link_pair().await;
        let config = config_with_client_peer(&pair.client_key, Vec::new());
        let local = directory(&config).local();
        let exit = config.peer_identity("exit").unwrap();
        let links = LinkRegistry::default();
        links.insert(pair.server_link.clone());
        let topology: SharedTopology = Arc::new(tokio::sync::RwLock::new(Topology::default()));

        let active = active_circuit(vec![local, exit], pair.server_link.instance());
        assert_eq!(
            active_path_proof_valid_until(&active, &links, &topology).await,
            Some(u64::MAX)
        );
        assert!(active_path_has_valid_proof(&active, &links, &topology).await);

        // A path without a second hop has no proof window at all.
        let one_hop = active_circuit(vec![local], pair.server_link.instance());
        assert!(
            active_path_proof_valid_until(&one_hop, &links, &topology)
                .await
                .is_none()
        );
        assert!(!active_path_has_valid_proof(&one_hop, &links, &topology).await);

        // The active link instance is not served by any registered Link.
        let stale = active_circuit(vec![node("source"), exit], 999);
        assert!(
            active_path_proof_valid_until(&stale, &links, &topology)
                .await
                .is_none()
        );
        assert!(!active_path_has_valid_proof(&stale, &links, &topology).await);
    }

    #[test]
    fn resolved_active_path_falls_back_to_send_budget_without_capacity() {
        let active = active_circuit(vec![node("source"), node("exit")], 7);
        let resolved = resolved_active_path("exit", &active, 42);
        assert_eq!(resolved.verified_inner_mtu, 900);
        assert_eq!(resolved.proof_valid_until, 42);
        assert_eq!(resolved.candidate_rank, usize::MAX);
    }

    #[tokio::test]
    async fn resolve_candidates_skips_manual_paths_without_a_matching_link() {
        let pair = link_pair().await;
        let relay_key = identity::generate();
        let mut config =
            config_with_client_peer(&pair.client_key, vec![vec!["a", "relay", "exit"]]);
        config.peers.insert(
            "relay".into(),
            crate::test_support::peer(identity::encode_public(&relay_key.verifying_key())),
        );
        let links = LinkRegistry::default();
        let topology: SharedTopology = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        let result = ResolutionView {
            config: &config,
            directory: &directory(&config),
            links: &links,
            topology: &topology,
        }
        .resolve_destination("exit", None, 1, 1)
        .await;
        // The manual path resolves to [local, relay, exit], but no registered
        // Link serves the relay first hop, so no candidate can be built.
        assert!(result.candidates.is_empty());
        assert!(matches!(
            result.desired.availability,
            crate::reconcile::Availability::TemporarilyUnavailable { .. }
        ));
    }

    #[tokio::test]
    async fn resolve_candidates_skips_manual_paths_without_downstream_evidence() {
        let relay_key = identity::generate();
        let pair = crate::test_support::LinkPairSpec {
            client_key: relay_key.clone(),
            ..Default::default()
        }
        .connect()
        .await;
        let relay = identity::NodeId::of(&relay_key.verifying_key());
        let mut config =
            config_with_client_peer(&identity::generate(), vec![vec!["a", "relay", "exit"]]);
        config.peers.insert(
            "relay".into(),
            crate::test_support::peer(identity::encode_public(&relay_key.verifying_key())),
        );
        // The relay first hop is served by a topology-ready Link, but the
        // topology carries no relay -> exit advertisement, so path_evidence
        // fails and the candidate is skipped.
        assert_eq!(pair.server_link.peer_identity, relay);
        let links = LinkRegistry::default();
        links
            .insert(pair.server_link.clone())
            .sync
            .mark_synchronized();
        let topology: SharedTopology = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        let result = ResolutionView {
            config: &config,
            directory: &directory(&config),
            links: &links,
            topology: &topology,
        }
        .resolve_destination("exit", None, 1, 1)
        .await;
        assert!(result.candidates.is_empty());
    }

    #[tokio::test]
    async fn resolve_destination_keeps_active_lease_as_proof_stale_without_candidates() {
        let pair = link_pair().await;
        let config = config_with_client_peer(&pair.client_key, Vec::new());
        let local = directory(&config).local();
        let exit = config.peer_identity("exit").unwrap();
        let links = LinkRegistry::default();
        links.insert(pair.server_link.clone());
        let topology: SharedTopology = Arc::new(tokio::sync::RwLock::new(Topology::default()));
        let active = active_circuit(vec![local, exit], pair.server_link.instance());
        let resolution = ResolutionView {
            config: &config,
            directory: &directory(&config),
            links: &links,
            topology: &topology,
        }
        .resolve_destination("exit", Some(&active), 3, 7)
        .await;
        assert!(resolution.candidates.is_empty());
        assert!(matches!(
            resolution.desired.availability,
            crate::reconcile::Availability::ProofStale {
                valid_until: u64::MAX
            }
        ));
        let path = resolution.desired.path.expect("active path preserved");
        assert_eq!(path.first_hop_link_instance, pair.server_link.instance());
        assert_eq!(path.proof_valid_until, u64::MAX);
        assert_eq!(path.candidate_rank, usize::MAX);
    }
}
