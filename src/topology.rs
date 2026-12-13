//! Signed link-state advertisements and deterministic constrained path search.
//! The topology database is intentionally independent from the carrier so it
//! can be tested without sockets and reused by future management APIs.
use crate::identity::{decode_public, encode_public, node_id};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use ed25519_dalek::{Signer, Verifier};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    sync::Arc,
};
use thiserror::Error;
use tokio::sync::Notify;

pub const MAX_NEIGHBORS_PER_LSA: usize = 1024;
pub const MAX_TOPOLOGY_LSAS: usize = 65_536;
pub const MAX_TOPOLOGY_NEIGHBORS: usize = 262_144;
/// Maximum encoded Snapshot size, including every transport frame overhead.
/// The daemon receiver applies the same limit to the LSA-only accounting.
pub const MAX_TOPOLOGY_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;
const TOPOLOGY_FRAME_HEADER_LEN: usize = 18;
const MAX_TOPOLOGY_FRAME_BYTES: usize = u16::MAX as usize + 3;
const MAX_TOPOLOGY_FRAME_LSAS: usize = 512;
const MAX_PATH_SEARCH_EXPANSIONS: usize = 65_536;
const MAX_PATH_WAYPOINTS: usize = crate::circuit::MAX_OPEN_PATH_HOPS;

fn node_bytes(value: &str) -> [u8; 16] {
    let mut out = [0; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).expect("node id");
    }
    out
}
fn node_string(bytes: [u8; 16]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkMetric {
    pub node: String,
    #[serde(default = "default_cost")]
    pub cost: u32,
    /// Maximum complete user IP packet this node can currently send to `node`.
    /// This is directional and already excludes Tinect's DATA and Physical
    /// Forward envelopes. Carrier-specific headers are normalized by Link.
    pub inner_mtu: u16,
}

fn default_cost() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkStateAdvertisement {
    pub origin: String,
    pub sequence: u64,
    pub expires_at: u64,
    pub neighbors: Vec<LinkMetric>,
    pub public_key: String,
    pub signature: String,
}

impl LinkStateAdvertisement {
    pub fn new(
        origin: impl Into<String>,
        key: &ed25519_dalek::SigningKey,
        sequence: u64,
        expires_at: u64,
        neighbors: Vec<LinkMetric>,
    ) -> Self {
        let mut advertisement = Self {
            origin: origin.into(),
            sequence,
            expires_at,
            neighbors,
            public_key: encode_public(&key.verifying_key()),
            signature: String::new(),
        };
        advertisement.signature =
            STANDARD_NO_PAD.encode(key.sign(&advertisement.signing_bytes()).to_bytes());
        advertisement
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = crate::wire::Writer::new();
        out.raw(&node_bytes(&self.origin));
        out.u64(self.sequence);
        out.u64(self.expires_at);
        out.u16(u16::try_from(self.neighbors.len()).expect("wire-sized neighbors"));
        for neighbor in &self.neighbors {
            out.raw(&node_bytes(&neighbor.node));
            out.u32(neighbor.cost);
            out.u16(neighbor.inner_mtu);
        }
        out.raw(
            &STANDARD_NO_PAD
                .decode(&self.public_key)
                .expect("public key"),
        );
        out.finish()
    }

    pub fn verify(&self) -> Result<(), TopologyError> {
        let key = decode_public(&self.public_key)
            .map_err(|error| TopologyError::Signature(error.to_string()))?;
        let raw = STANDARD_NO_PAD
            .decode(&self.signature)
            .map_err(|error| TopologyError::Signature(error.to_string()))?;
        let signature = ed25519_dalek::Signature::from_slice(&raw)
            .map_err(|error| TopologyError::Signature(error.to_string()))?;
        key.verify(&self.signing_bytes(), &signature)
            .map_err(|error| TopologyError::Signature(error.to_string()))
    }
    /// Exact LSA wire length: the 66-byte signing header and 64-byte signature,
    /// each written raw, plus 22 bytes per neighbor.
    pub fn wire_len(&self) -> usize {
        self.neighbors.len().saturating_mul(22).saturating_add(130)
    }
    pub fn encode_wire(&self, out: &mut crate::wire::Writer) -> Result<(), crate::wire::Error> {
        out.raw(&self.signing_bytes());
        out.raw(
            &STANDARD_NO_PAD
                .decode(&self.signature)
                .map_err(|_| crate::wire::Error::Invalid("base64 key material"))?,
        );
        Ok(())
    }
    pub fn decode_wire(input: &mut crate::wire::Reader<'_>) -> Result<Self, crate::wire::Error> {
        let origin = node_string(input.raw()?);
        let sequence = input.u64()?;
        let expires_at = input.u64()?;
        let count = usize::from(input.u16()?);
        if count > MAX_NEIGHBORS_PER_LSA {
            return Err(crate::wire::Error::Length);
        }
        let mut neighbors = Vec::with_capacity(count);
        for _ in 0..count {
            neighbors.push(LinkMetric {
                node: node_string(input.raw()?),
                cost: input.u32()?,
                inner_mtu: input.u16()?,
            });
        }
        let public_key = STANDARD_NO_PAD.encode(input.raw::<32>()?);
        let signature = STANDARD_NO_PAD.encode(input.raw::<64>()?);
        Ok(Self {
            origin,
            sequence,
            expires_at,
            neighbors,
            public_key,
            signature,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathConstraint {
    #[serde(default)]
    pub prefer_via: Vec<String>,
    #[serde(default)]
    pub require_via: Vec<String>,
    #[serde(default)]
    pub avoid: Vec<String>,
    #[serde(default)]
    pub max_hops: Option<usize>,
}

impl PathConstraint {
    pub fn validate(&self) -> Result<(), String> {
        if self
            .max_hops
            .is_some_and(|hops| hops == 0 || hops >= crate::circuit::MAX_OPEN_PATH_HOPS)
        {
            return Err(format!(
                "max_hops must be in 1..={}",
                crate::circuit::MAX_OPEN_PATH_HOPS - 1
            ));
        }
        for (field, nodes) in [
            ("prefer_via", &self.prefer_via),
            ("require_via", &self.require_via),
            ("avoid", &self.avoid),
        ] {
            if nodes.len() > MAX_PATH_WAYPOINTS {
                return Err(format!("{field} exceeds {MAX_PATH_WAYPOINTS} entries"));
            }
            let unique = nodes.iter().collect::<HashSet<_>>();
            if unique.len() != nodes.len() {
                return Err(format!("{field} contains duplicate nodes"));
            }
        }
        Ok(())
    }

    fn effective_max_hops(&self) -> usize {
        self.max_hops
            .unwrap_or(crate::circuit::MAX_OPEN_PATH_HOPS - 1)
            .clamp(1, crate::circuit::MAX_OPEN_PATH_HOPS - 1)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedPath {
    pub nodes: Vec<String>,
    pub cost: u64,
}

/// Result of accepting one topology batch. Renewals must propagate without
/// waking consumers that only care about changes to the reachable path set.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TopologyApplyResult {
    pub fanout: Vec<LinkStateAdvertisement>,
    pub generation_changed: bool,
}

#[derive(Clone, Default)]
pub struct Topology {
    advertisements: HashMap<String, LinkStateAdvertisement>,
    /// Monotonic semantic versions for directional confirmed capacities.
    /// These versions intentionally survive LSA refreshes and expiry so an
    /// old asynchronous capacity event can never move a path budget back.
    capacity_generations: HashMap<(String, String), u64>,
    next_capacity_generation: u64,
    neighbor_count: usize,
    generation: u64,
    /// Fired whenever the reachable path set may have changed.  Consumers
    /// (circuit workers, the reconciler) wait on this instead of polling the
    /// generation on a timer, so a topology change is an event, not a bus.
    changed: Arc<Notify>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TopologyError {
    #[error("invalid topology signature: {0}")]
    Signature(String),
    #[error("topology advertisement expired")]
    Expired,
    #[error("topology advertisement replayed")]
    Replay,
    #[error("topology origin cannot list itself as a neighbor")]
    SelfNeighbor,
    #[error("topology advertisement contains a duplicate neighbor")]
    DuplicateNeighbor,
    #[error("topology capacity exhausted")]
    Capacity,
}

/// Encoded bytes occupied by Snapshot frames, including each control frame's
/// header and the actual chunk boundaries used by the sender.
pub fn snapshot_wire_bytes<'a>(
    advertisements: impl IntoIterator<Item = &'a LinkStateAdvertisement>,
) -> usize {
    let mut total = 0usize;
    let mut chunk_bytes = TOPOLOGY_FRAME_HEADER_LEN;
    let mut chunk_lsas = 0usize;
    for advertisement in advertisements {
        let lsa_bytes = advertisement.wire_len();
        if chunk_lsas == MAX_TOPOLOGY_FRAME_LSAS
            || chunk_bytes.saturating_add(lsa_bytes) > MAX_TOPOLOGY_FRAME_BYTES
        {
            total = total.saturating_add(chunk_bytes);
            chunk_bytes = TOPOLOGY_FRAME_HEADER_LEN;
            chunk_lsas = 0;
        }
        chunk_bytes = chunk_bytes.saturating_add(lsa_bytes);
        chunk_lsas += 1;
    }
    total.saturating_add(chunk_bytes)
}

impl Topology {
    fn check_admission(&self, advertisement: &LinkStateAdvertisement) -> Result<(), TopologyError> {
        if advertisement.neighbors.len() > MAX_NEIGHBORS_PER_LSA {
            return Err(TopologyError::Capacity);
        }
        let unique = advertisement
            .neighbors
            .iter()
            .map(|neighbor| &neighbor.node)
            .collect::<HashSet<_>>();
        if unique.len() != advertisement.neighbors.len() {
            return Err(TopologyError::DuplicateNeighbor);
        }
        let previous = self.advertisements.get(&advertisement.origin);
        if previous.is_none() && self.advertisements.len() >= MAX_TOPOLOGY_LSAS {
            return Err(TopologyError::Capacity);
        }
        let projected = self
            .neighbor_count
            .saturating_sub(previous.map_or(0, |previous| previous.neighbors.len()))
            .saturating_add(advertisement.neighbors.len());
        if projected > MAX_TOPOLOGY_NEIGHBORS {
            return Err(TopologyError::Capacity);
        }
        let snapshot_bytes = snapshot_wire_bytes(
            self.advertisements
                .values()
                .filter(|existing| existing.origin != advertisement.origin)
                .chain(std::iter::once(advertisement)),
        );
        if snapshot_bytes > MAX_TOPOLOGY_SNAPSHOT_BYTES {
            return Err(TopologyError::Capacity);
        }
        Ok(())
    }

    fn install_advertisement(&mut self, advertisement: LinkStateAdvertisement) {
        self.neighbor_count = self
            .neighbor_count
            .saturating_sub(
                self.advertisements
                    .get(&advertisement.origin)
                    .map_or(0, |previous| previous.neighbors.len()),
            )
            .saturating_add(advertisement.neighbors.len());
        self.advertisements
            .insert(advertisement.origin.clone(), advertisement);
    }

    pub fn insert_local(
        &mut self,
        advertisement: LinkStateAdvertisement,
    ) -> Result<(), TopologyError> {
        self.check_admission(&advertisement)?;
        let previous = self.advertisements.get(&advertisement.origin).cloned();
        let changed = self
            .advertisements
            .get(&advertisement.origin)
            .is_none_or(|previous| previous.neighbors != advertisement.neighbors);
        self.update_capacity_generations(&advertisement.origin, previous.as_ref(), &advertisement);
        self.install_advertisement(advertisement);
        if changed {
            self.bump_generation();
        }
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// A cloneable change signal for event-driven consumers.  Each `notified`
    /// future registered through this handle wakes once per topology change;
    /// callers that need to close the check-then-wait race must call
    /// `Notified::enable` before inspecting the database.
    pub fn changed(&self) -> Arc<Notify> {
        self.changed.clone()
    }

    fn bump_generation(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.changed.notify_waiters();
    }

    pub fn node_count(&self, now: u64) -> usize {
        self.advertisements
            .values()
            .filter(|advertisement| advertisement.expires_at > now)
            .count()
    }

    /// Returns the currently advertised directional user IP capacity for one
    /// topology edge. Expired advertisements are never usable.
    pub fn link_inner_mtu(&self, from: &str, to: &str, now: u64) -> Option<u16> {
        self.advertisements
            .get(from)
            .filter(|advertisement| advertisement.expires_at > now)
            .and_then(|advertisement| {
                advertisement
                    .neighbors
                    .iter()
                    .find(|neighbor| neighbor.node == to)
                    .map(|neighbor| neighbor.inner_mtu)
            })
    }

    /// Returns the accepted directional capacity and its semantic generation.
    /// LSA sequence and expiry are deliberately absent from this value.
    pub fn link_inner_mtu_with_generation(
        &self,
        from: &str,
        to: &str,
        now: u64,
    ) -> Option<(u16, u64)> {
        let capacity = self.link_inner_mtu(from, to, now)?;
        let generation = self
            .capacity_generations
            .get(&(from.to_owned(), to.to_owned()))
            .copied()
            .unwrap_or(0);
        Some((capacity, generation))
    }

    pub fn link_proof_valid_until(&self, from: &str, to: &str, now: u64) -> Option<u64> {
        self.advertisements
            .get(from)
            .filter(|advertisement| advertisement.expires_at > now)
            .and_then(|advertisement| {
                advertisement
                    .neighbors
                    .iter()
                    .find(|neighbor| neighbor.node == to)
                    .map(|_| advertisement.expires_at)
            })
    }

    #[cfg(test)]
    pub fn capacity_generation(&self, from: &str, to: &str) -> u64 {
        self.capacity_generations
            .get(&(from.to_owned(), to.to_owned()))
            .copied()
            .unwrap_or(0)
    }

    /// Stable, non-expired LSAs that have already passed `apply` validation.
    /// The carrier uses this pure snapshot to construct bounded topology
    /// batches without moving transport concerns into this module.
    pub fn active_advertisements(&self, now: u64) -> Vec<LinkStateAdvertisement> {
        let mut advertisements = self
            .advertisements
            .values()
            .filter(|advertisement| advertisement.expires_at > now)
            .cloned()
            .collect::<Vec<_>>();
        advertisements.sort_by(|left, right| left.origin.cmp(&right.origin));
        advertisements
    }

    /// A deterministic Graphviz view suitable for `tinect topology | dot`.
    #[cfg(test)]
    pub fn dot(&self, now: u64) -> String {
        self.dot_with_names(now, |_| None)
    }

    /// Renders a graph with an optional local presentation name alongside the
    /// fingerprint. Names are not retained in topology advertisements.
    pub fn dot_with_names<F>(&self, now: u64, name_for_identity: F) -> String
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut output = String::from("digraph tinect {\n  rankdir=LR;\n");
        let mut origins = self.advertisements.keys().collect::<Vec<_>>();
        origins.sort();
        for origin in origins {
            let advertisement = &self.advertisements[origin];
            if advertisement.expires_at <= now {
                continue;
            }
            let origin_label = dot_node_label(origin, name_for_identity(origin).as_deref());
            output.push_str(&format!("  \"{origin_label}\";\n"));
            for neighbor in &advertisement.neighbors {
                let neighbor_label =
                    dot_node_label(&neighbor.node, name_for_identity(&neighbor.node).as_deref());
                output.push_str(&format!(
                    "  \"{origin_label}\" -> \"{neighbor_label}\" [label=\"{}\"];\n",
                    neighbor.cost
                ));
            }
        }
        output.push_str("}\n");
        output
    }

    pub fn apply(
        &mut self,
        advertisement: LinkStateAdvertisement,
        now: u64,
    ) -> Result<bool, TopologyError> {
        advertisement.verify()?;
        let key = decode_public(&advertisement.public_key)
            .map_err(|error| TopologyError::Signature(error.to_string()))?;
        if advertisement.origin != node_id(&key) {
            return Err(TopologyError::Signature(
                "topology origin does not match public key".into(),
            ));
        }
        if advertisement.expires_at <= now {
            return Err(TopologyError::Expired);
        }
        if advertisement
            .neighbors
            .iter()
            .any(|neighbor| neighbor.node == advertisement.origin)
        {
            return Err(TopologyError::SelfNeighbor);
        }
        if advertisement.neighbors.len() > MAX_NEIGHBORS_PER_LSA {
            return Err(TopologyError::Signature(
                "topology advertisement has too many neighbors".into(),
            ));
        }
        if self
            .advertisements
            .get(&advertisement.origin)
            .is_some_and(|previous| previous.sequence >= advertisement.sequence)
        {
            return Err(TopologyError::Replay);
        }
        self.check_admission(&advertisement)?;
        let previous = self.advertisements.get(&advertisement.origin).cloned();
        let changed = self
            .advertisements
            .get(&advertisement.origin)
            .is_none_or(|previous| {
                previous.expires_at <= now || previous.neighbors != advertisement.neighbors
            });
        if let Some(previous) = previous
            .as_ref()
            .filter(|previous| previous.expires_at <= now)
        {
            for neighbor in &previous.neighbors {
                self.bump_capacity_generation(&advertisement.origin, &neighbor.node);
                self.capacity_generations
                    .remove(&(advertisement.origin.clone(), neighbor.node.clone()));
            }
        }
        self.update_capacity_generations(
            &advertisement.origin,
            previous
                .as_ref()
                .filter(|previous| previous.expires_at > now),
            &advertisement,
        );
        self.install_advertisement(advertisement);
        if changed {
            self.bump_generation();
        }
        Ok(true)
    }

    fn update_capacity_generations(
        &mut self,
        origin: &str,
        previous: Option<&LinkStateAdvertisement>,
        next: &LinkStateAdvertisement,
    ) {
        let mut neighbors = HashSet::new();
        if let Some(previous) = previous {
            neighbors.extend(
                previous
                    .neighbors
                    .iter()
                    .map(|neighbor| neighbor.node.clone()),
            );
        }
        neighbors.extend(next.neighbors.iter().map(|neighbor| neighbor.node.clone()));
        for neighbor in neighbors {
            let previous_capacity = previous.and_then(|advertisement| {
                advertisement
                    .neighbors
                    .iter()
                    .find(|candidate| candidate.node == neighbor)
                    .map(|candidate| candidate.inner_mtu)
            });
            let next_capacity = next
                .neighbors
                .iter()
                .find(|candidate| candidate.node == neighbor)
                .map(|candidate| candidate.inner_mtu);
            if previous_capacity != next_capacity {
                self.bump_capacity_generation(origin, &neighbor);
                if next_capacity.is_none() {
                    self.capacity_generations
                        .remove(&(origin.to_owned(), neighbor.clone()));
                }
            }
        }
    }

    fn bump_capacity_generation(&mut self, origin: &str, neighbor: &str) {
        self.next_capacity_generation = self.next_capacity_generation.saturating_add(1).max(1);
        self.capacity_generations.insert(
            (origin.to_owned(), neighbor.to_owned()),
            self.next_capacity_generation,
        );
    }

    /// Validate and install a complete topology Snapshot as one database
    /// transaction. Expired and replayed records have the same benign
    /// semantics as individual updates; every other error leaves the live
    /// database unchanged.
    pub fn apply_snapshot(
        &mut self,
        advertisements: Vec<LinkStateAdvertisement>,
        now: u64,
    ) -> Result<TopologyApplyResult, TopologyError> {
        let mut staged = self.clone();
        let mut result = TopologyApplyResult::default();
        for advertisement in advertisements {
            let generation_before = staged.generation();
            match staged.apply(advertisement.clone(), now) {
                Ok(true) => {
                    result.generation_changed |= staged.generation() != generation_before;
                    result.fanout.push(advertisement);
                }
                Ok(false) | Err(TopologyError::Expired) | Err(TopologyError::Replay) => {}
                Err(error) => return Err(error),
            }
        }
        *self = staged;
        Ok(result)
    }

    pub fn prune(&mut self, now: u64) -> bool {
        let before = self.advertisements.len();
        let expired = self
            .advertisements
            .values()
            .filter(|advertisement| advertisement.expires_at <= now)
            .map(|advertisement| {
                (
                    advertisement.origin.clone(),
                    advertisement
                        .neighbors
                        .iter()
                        .map(|neighbor| neighbor.node.clone())
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>();
        for (origin, neighbors) in expired {
            self.neighbor_count = self.neighbor_count.saturating_sub(neighbors.len());
            for neighbor in neighbors {
                self.bump_capacity_generation(&origin, &neighbor);
                self.capacity_generations
                    .remove(&(origin.clone(), neighbor));
            }
        }
        self.advertisements
            .retain(|_, advertisement| advertisement.expires_at > now);
        let changed = self.advertisements.len() != before;
        if changed {
            self.bump_generation();
        }
        changed
    }

    pub fn best_path(
        &self,
        source: &str,
        destination: &str,
        constraint: &PathConstraint,
        now: u64,
    ) -> Option<ComputedPath> {
        let max_hops = constraint.effective_max_hops();
        let forbidden = constraint.avoid.iter().cloned().collect::<HashSet<_>>();
        if forbidden.contains(source) || forbidden.contains(destination) {
            return None;
        }
        if constraint.prefer_via.is_empty() && constraint.require_via.is_empty() {
            return self.dijkstra(source, destination, now, max_hops, &forbidden);
        }
        let mut best = None;
        let mut expansions = 0_usize;
        let mut visited = HashSet::from([source.to_owned()]);
        let mut nodes = vec![source.to_owned()];
        self.walk(
            source,
            destination,
            constraint,
            now,
            max_hops,
            &forbidden,
            &mut visited,
            &mut nodes,
            0,
            &mut best,
            &mut expansions,
        );
        if expansions >= MAX_PATH_SEARCH_EXPANSIONS {
            None
        } else {
            best
        }
    }

    fn dijkstra(
        &self,
        source: &str,
        destination: &str,
        now: u64,
        max_hops: usize,
        forbidden: &HashSet<String>,
    ) -> Option<ComputedPath> {
        // A cheaper route with more hops may not extend to the hop limit.
        // Retain the best cost/lexicographic sequence per node *and hop count*.
        let initial = vec![source.to_owned()];
        let mut heap = BinaryHeap::from([Reverse((0_u64, initial.len(), initial.clone()))]);
        let mut best = HashMap::from([((source.to_owned(), 0_usize), (0_u64, initial))]);
        while let Some(Reverse((cost, _, nodes))) = heap.pop() {
            let current = nodes.last().expect("nonempty path");
            let hops = nodes.len().saturating_sub(1);
            if best.get(&(current.clone(), hops)) != Some(&(cost, nodes.clone())) {
                continue;
            }
            if current == destination {
                return Some(ComputedPath { nodes, cost });
            }
            if hops >= max_hops {
                continue;
            }
            let Some(advertisement) = self.advertisements.get(current) else {
                continue;
            };
            if advertisement.expires_at <= now {
                continue;
            }
            for neighbor in &advertisement.neighbors {
                if forbidden.contains(&neighbor.node) || nodes.contains(&neighbor.node) {
                    continue;
                }
                let mut next = nodes.clone();
                next.push(neighbor.node.clone());
                let next_cost = cost.saturating_add(u64::from(neighbor.cost));
                let key = (neighbor.node.clone(), next.len().saturating_sub(1));
                let value = (next_cost, next.clone());
                if best
                    .get(&key)
                    .is_none_or(|current_best| value < *current_best)
                {
                    best.insert(key, value.clone());
                    heap.push(Reverse((next_cost, next.len(), next)));
                }
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(
        &self,
        current: &str,
        destination: &str,
        constraint: &PathConstraint,
        now: u64,
        max_hops: usize,
        forbidden: &HashSet<String>,
        visited: &mut HashSet<String>,
        nodes: &mut Vec<String>,
        cost: u64,
        best: &mut Option<ComputedPath>,
        expansions: &mut usize,
    ) {
        if *expansions >= MAX_PATH_SEARCH_EXPANSIONS {
            return;
        }
        *expansions += 1;
        if current == destination {
            if constraint
                .require_via
                .iter()
                .all(|node| nodes.contains(node))
            {
                let candidate = ComputedPath {
                    nodes: nodes.clone(),
                    cost,
                };
                if best.as_ref().is_none_or(|incumbent| {
                    path_rank(constraint, &candidate) < path_rank(constraint, incumbent)
                }) {
                    *best = Some(candidate);
                }
            }
            return;
        }
        if nodes.len().saturating_sub(1) >= max_hops {
            return;
        }
        let Some(advertisement) = self.advertisements.get(current) else {
            return;
        };
        if advertisement.expires_at <= now {
            return;
        }
        let mut neighbors = advertisement.neighbors.iter().collect::<Vec<_>>();
        neighbors.sort_by(|left, right| left.node.cmp(&right.node));
        for neighbor in neighbors {
            if forbidden.contains(&neighbor.node) || !visited.insert(neighbor.node.clone()) {
                continue;
            }
            nodes.push(neighbor.node.clone());
            self.walk(
                &neighbor.node,
                destination,
                constraint,
                now,
                max_hops,
                forbidden,
                visited,
                nodes,
                cost.saturating_add(u64::from(neighbor.cost)),
                best,
                expansions,
            );
            nodes.pop();
            visited.remove(&neighbor.node);
        }
    }
}

fn path_rank(constraint: &PathConstraint, path: &ComputedPath) -> (usize, u64, usize, Vec<String>) {
    (
        constraint
            .prefer_via
            .iter()
            .filter(|node| !path.nodes.contains(node))
            .count(),
        path.cost,
        path.nodes.len(),
        path.nodes.clone(),
    )
}

fn dot_node_label(identity: &str, name: Option<&str>) -> String {
    let escape = |value: &str| value.replace('\\', "\\\\").replace('"', "\\\"");
    match name {
        Some(name) => format!("{}\\n{}", escape(name), escape(identity)),
        None => escape(identity),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_replay_expiry_and_identity_mismatch() {
        let key = crate::identity::generate();
        let identity = node_id(&key.verifying_key());
        let advertisement = LinkStateAdvertisement::new(identity.clone(), &key, 1, 100, vec![]);
        let mut topology = Topology::default();
        assert!(topology.apply(advertisement.clone(), 1).is_ok());
        assert_eq!(topology.apply(advertisement, 1), Err(TopologyError::Replay));
        let expired = LinkStateAdvertisement::new(identity, &key, 2, 1, vec![]);
        assert_eq!(topology.apply(expired, 1), Err(TopologyError::Expired));
        assert!(topology.prune(100));
        assert_eq!(topology.generation(), 2);
    }

    #[tokio::test]
    async fn applied_and_pruned_changes_wake_notified_waiters() {
        let key = crate::identity::generate();
        let identity = node_id(&key.verifying_key());
        let mut topology = Topology::default();
        let changed = topology.changed();

        let applied = changed.notified();
        tokio::pin!(applied);
        applied.as_mut().enable();
        assert!(
            topology
                .apply(
                    LinkStateAdvertisement::new(identity.clone(), &key, 1, 100, vec![]),
                    1
                )
                .is_ok()
        );
        tokio::time::timeout(std::time::Duration::from_secs(1), applied)
            .await
            .expect("an accepted LSA wakes waiters");

        let pruned = changed.notified();
        tokio::pin!(pruned);
        pruned.as_mut().enable();
        assert!(topology.prune(100));
        tokio::time::timeout(std::time::Duration::from_secs(1), pruned)
            .await
            .expect("an expiry that removes state wakes waiters");
    }

    #[test]
    fn constrained_search_prefers_waypoint_and_avoids_nodes() {
        let a = crate::identity::generate();
        let b = crate::identity::generate();
        let c = crate::identity::generate();
        let d = crate::identity::generate();
        let ids = HashMap::from([
            ("a", node_id(&a.verifying_key())),
            ("b", node_id(&b.verifying_key())),
            ("c", node_id(&c.verifying_key())),
            ("d", node_id(&d.verifying_key())),
        ]);
        let mut topology = Topology::default();
        for (name, key, neighbors) in [
            ("a", &a, vec![("b", 1), ("c", 2)]),
            ("b", &b, vec![("d", 1)]),
            ("c", &c, vec![("d", 1)]),
        ] {
            topology
                .apply(
                    LinkStateAdvertisement::new(
                        ids[name].clone(),
                        key,
                        1,
                        100,
                        neighbors
                            .into_iter()
                            .map(|(node, cost)| LinkMetric {
                                node: ids[node].clone(),
                                cost,
                                inner_mtu: 1200,
                            })
                            .collect(),
                    ),
                    1,
                )
                .unwrap();
        }
        let preferred = topology
            .best_path(
                &ids["a"],
                &ids["d"],
                &PathConstraint {
                    prefer_via: vec![ids["c"].clone()],
                    ..Default::default()
                },
                1,
            )
            .unwrap();
        assert_eq!(
            preferred.nodes,
            vec![ids["a"].clone(), ids["c"].clone(), ids["d"].clone()]
        );
        let avoided = topology
            .best_path(
                &ids["a"],
                &ids["d"],
                &PathConstraint {
                    avoid: vec![ids["c"].clone()],
                    ..Default::default()
                },
                1,
            )
            .unwrap();
        assert_eq!(
            avoided.nodes,
            vec![ids["a"].clone(), ids["b"].clone(), ids["d"].clone()]
        );
    }

    #[test]
    fn dot_can_show_a_local_name_alongside_the_wire_identity() {
        let key = crate::identity::generate();
        let identity = node_id(&key.verifying_key());
        let mut topology = Topology::default();
        topology
            .insert_local(LinkStateAdvertisement::new(
                identity.clone(),
                &key,
                1,
                100,
                vec![],
            ))
            .unwrap();

        let dot =
            topology.dot_with_names(1, |node| (node == identity).then_some("edge-a".to_owned()));
        assert!(dot.contains(&format!("edge-a\\n{identity}")));
        assert!(topology.dot(1).contains(&identity));
    }

    #[test]
    fn advertised_inner_mtu_is_directional_and_signature_bound() {
        let a = crate::identity::generate();
        let b = crate::identity::generate();
        let a_id = node_id(&a.verifying_key());
        let b_id = node_id(&b.verifying_key());
        let advertisement = LinkStateAdvertisement::new(
            a_id.clone(),
            &a,
            1,
            100,
            vec![LinkMetric {
                node: b_id.clone(),
                cost: 1,
                inner_mtu: 1300,
            }],
        );
        let mut topology = Topology::default();
        topology.apply(advertisement.clone(), 1).unwrap();
        assert_eq!(topology.link_inner_mtu(&a_id, &b_id, 1), Some(1300));
        assert_eq!(topology.link_inner_mtu(&b_id, &a_id, 1), None);
        assert_eq!(topology.link_inner_mtu(&a_id, &b_id, 100), None);

        let mut tampered = advertisement;
        tampered.neighbors[0].inner_mtu = 1400;
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn capacity_generation_changes_only_when_directional_capacity_changes() {
        let a = crate::identity::generate();
        let b = crate::identity::generate();
        let a_id = node_id(&a.verifying_key());
        let b_id = node_id(&b.verifying_key());
        let mut topology = Topology::default();
        let advertisement = |sequence, expires_at, inner_mtu| {
            LinkStateAdvertisement::new(
                a_id.clone(),
                &a,
                sequence,
                expires_at,
                vec![LinkMetric {
                    node: b_id.clone(),
                    cost: 1,
                    inner_mtu,
                }],
            )
        };
        assert!(topology.apply(advertisement(1, 100, 1200), 1).unwrap());
        assert_eq!(topology.capacity_generation(&a_id, &b_id), 1);
        assert!(topology.apply(advertisement(2, 120, 1200), 1).unwrap());
        assert_eq!(topology.capacity_generation(&a_id, &b_id), 1);
        assert!(topology.apply(advertisement(3, 140, 1300), 1).unwrap());
        assert_eq!(topology.capacity_generation(&a_id, &b_id), 2);
        assert_eq!(
            topology.link_inner_mtu_with_generation(&a_id, &b_id, 1),
            Some((1300, 2))
        );
    }

    #[test]
    fn removing_and_readding_an_edge_invalidates_old_capacity_events() {
        let a = crate::identity::generate();
        let b = crate::identity::generate();
        let a_id = node_id(&a.verifying_key());
        let b_id = node_id(&b.verifying_key());
        let advertisement = |sequence, expires_at, neighbors| {
            LinkStateAdvertisement::new(a_id.clone(), &a, sequence, expires_at, neighbors)
        };
        let edge = || LinkMetric {
            node: b_id.clone(),
            cost: 1,
            inner_mtu: 1200,
        };
        let mut topology = Topology::default();
        topology
            .apply(advertisement(1, 100, vec![edge()]), 1)
            .unwrap();
        assert_eq!(topology.capacity_generation(&a_id, &b_id), 1);
        topology.apply(advertisement(2, 100, vec![]), 1).unwrap();
        assert_eq!(topology.capacity_generations.len(), 0);
        assert_eq!(topology.capacity_generation(&a_id, &b_id), 0);
        topology
            .apply(advertisement(3, 100, vec![edge()]), 1)
            .unwrap();
        assert_eq!(topology.capacity_generation(&a_id, &b_id), 3);
    }

    #[test]
    fn expiring_an_edge_invalidates_events_before_the_same_capacity_returns() {
        let a = crate::identity::generate();
        let b = crate::identity::generate();
        let a_id = node_id(&a.verifying_key());
        let b_id = node_id(&b.verifying_key());
        let edge = || LinkMetric {
            node: b_id.clone(),
            cost: 1,
            inner_mtu: 1200,
        };
        let mut topology = Topology::default();
        topology
            .apply(
                LinkStateAdvertisement::new(a_id.clone(), &a, 1, 2, vec![edge()]),
                1,
            )
            .unwrap();
        assert!(topology.prune(2));
        assert!(topology.capacity_generations.is_empty());
        assert_eq!(topology.capacity_generation(&a_id, &b_id), 0);
        topology
            .apply(
                LinkStateAdvertisement::new(a_id.clone(), &a, 2, 10, vec![edge()]),
                2,
            )
            .unwrap();
        assert_eq!(topology.capacity_generation(&a_id, &b_id), 3);
    }

    #[test]
    fn topology_queries_cover_expiry_constraints_and_rendered_edges() {
        let a = crate::identity::generate();
        let b = crate::identity::generate();
        let a_id = node_id(&a.verifying_key());
        let b_id = node_id(&b.verifying_key());
        let edge = |inner_mtu| LinkMetric {
            node: b_id.clone(),
            cost: 3,
            inner_mtu,
        };
        let mut topology = Topology::default();
        topology
            .apply(
                LinkStateAdvertisement::new(a_id.clone(), &a, 1, 100, vec![edge(1200)]),
                1,
            )
            .unwrap();

        assert_eq!(topology.node_count(1), 1);
        assert_eq!(
            topology.link_inner_mtu_with_generation(&a_id, &b_id, 1),
            Some((1200, 1))
        );
        assert_eq!(topology.link_proof_valid_until(&a_id, &b_id, 1), Some(100));
        assert_eq!(topology.active_advertisements(1).len(), 1);
        let dot =
            topology.dot_with_names(1, |node| (node == a_id).then_some("local\"node".to_owned()));
        assert!(dot.contains("local\\\"node"));
        assert!(dot.contains(&format!("-> \"{b_id}\" [label=\"3\"]")));

        assert!(
            topology
                .best_path(&a_id, &b_id, &PathConstraint::default(), 1)
                .is_some()
        );
        assert!(
            topology
                .best_path(
                    &a_id,
                    &b_id,
                    &PathConstraint {
                        avoid: vec![a_id.clone()],
                        ..Default::default()
                    },
                    1,
                )
                .is_none()
        );
        assert!(
            topology
                .best_path(
                    &a_id,
                    &b_id,
                    &PathConstraint {
                        require_via: vec![a_id.clone()],
                        max_hops: Some(1),
                        ..Default::default()
                    },
                    1,
                )
                .is_some()
        );
        assert!(
            topology
                .best_path(
                    &a_id,
                    &b_id,
                    &PathConstraint {
                        require_via: vec![crate::identity::node_id(
                            &crate::identity::generate().verifying_key(),
                        )],
                        ..Default::default()
                    },
                    1,
                )
                .is_none()
        );

        topology
            .apply(
                LinkStateAdvertisement::new(a_id.clone(), &a, 2, 200, vec![edge(1300)]),
                100,
            )
            .unwrap();
        assert_eq!(topology.capacity_generation(&a_id, &b_id), 3);
        assert_eq!(topology.link_inner_mtu(&a_id, &b_id, 200), None);
        assert!(topology.active_advertisements(200).is_empty());
        assert_eq!(topology.dot(200), "digraph tinect {\n  rankdir=LR;\n}\n");
    }

    #[test]
    fn snapshot_validation_is_atomic() {
        let valid_key = crate::identity::generate();
        let invalid_key = crate::identity::generate();
        let valid_origin = node_id(&valid_key.verifying_key());
        let invalid_origin = node_id(&invalid_key.verifying_key());
        let valid = LinkStateAdvertisement::new(valid_origin, &valid_key, 1, 100, vec![]);
        let invalid = LinkStateAdvertisement::new(
            invalid_origin.clone(),
            &invalid_key,
            1,
            100,
            vec![LinkMetric {
                node: invalid_origin,
                cost: 1,
                inner_mtu: 1200,
            }],
        );
        let mut topology = Topology::default();
        assert_eq!(
            topology.apply_snapshot(vec![valid, invalid], 1),
            Err(TopologyError::SelfNeighbor)
        );
        assert_eq!(topology.node_count(1), 0);
    }

    #[test]
    fn decode_wire_rejects_excessive_neighbor_counts() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&[0u8; 16]);
        wire.extend_from_slice(&1u64.to_be_bytes());
        wire.extend_from_slice(&100u64.to_be_bytes());
        wire.extend_from_slice(&(MAX_NEIGHBORS_PER_LSA as u16 + 1).to_be_bytes());
        let mut reader = crate::wire::Reader::new(&wire);
        assert_eq!(
            LinkStateAdvertisement::decode_wire(&mut reader),
            Err(crate::wire::Error::Length)
        );
    }

    #[test]
    fn validate_rejects_excessive_neighbor_counts() {
        let key = crate::identity::generate();
        let identity = node_id(&key.verifying_key());
        let neighbors = (0..=MAX_NEIGHBORS_PER_LSA)
            .map(|index| LinkMetric {
                node: format!("{index:032x}"),
                cost: 1,
                inner_mtu: 1200,
            })
            .collect();
        let advertisement = LinkStateAdvertisement::new(identity.clone(), &key, 1, 100, neighbors);
        let mut topology = Topology::default();
        assert_eq!(
            topology.apply(advertisement, 1),
            Err(TopologyError::Signature(
                "topology advertisement has too many neighbors".into()
            ))
        );
    }

    #[test]
    fn path_walk_stops_on_hop_limit_missing_and_expired_advertisements() {
        let a = crate::identity::generate();
        let b = crate::identity::generate();
        let c = crate::identity::generate();
        let d = crate::identity::generate();
        let e = crate::identity::generate();
        let a_id = node_id(&a.verifying_key());
        let b_id = node_id(&b.verifying_key());
        let c_id = node_id(&c.verifying_key());
        let d_id = node_id(&d.verifying_key());
        let e_id = node_id(&e.verifying_key());
        let mut topology = Topology::default();
        // a -> b (expired by the time of the late query), a -> d (transit node
        // without an advertisement), a -> c (direct).
        topology
            .apply(
                LinkStateAdvertisement::new(
                    a_id.clone(),
                    &a,
                    1,
                    5,
                    vec![
                        LinkMetric {
                            node: b_id.clone(),
                            cost: 1,
                            inner_mtu: 1200,
                        },
                        LinkMetric {
                            node: d_id.clone(),
                            cost: 1,
                            inner_mtu: 1200,
                        },
                        LinkMetric {
                            node: c_id.clone(),
                            cost: 1,
                            inner_mtu: 1200,
                        },
                    ],
                ),
                1,
            )
            .unwrap();
        topology
            .apply(
                LinkStateAdvertisement::new(b_id.clone(), &b, 1, 5, vec![]),
                1,
            )
            .unwrap();
        // A hop limit of 1 still reaches the direct neighbor c; the detour
        // through b is cut by the hop limit.
        assert!(
            topology
                .best_path(
                    &a_id,
                    &c_id,
                    &PathConstraint {
                        max_hops: Some(1),
                        ..Default::default()
                    },
                    1,
                )
                .is_some()
        );
        // Expired advertisements are not traversed.
        assert!(
            topology
                .best_path(&a_id, &b_id, &PathConstraint::default(), 100,)
                .is_none()
        );
        // A destination behind a transit node without an advertisement is
        // unreachable.
        assert!(
            topology
                .best_path(&a_id, &e_id, &PathConstraint::default(), 1,)
                .is_none()
        );
    }

    #[test]
    fn topology_admission_is_bounded_but_existing_origins_can_renew() {
        let key = crate::identity::generate();
        let peer = crate::identity::generate();
        let origin = node_id(&key.verifying_key());
        let peer_id = node_id(&peer.verifying_key());
        let advertisement = |sequence| {
            LinkStateAdvertisement::new(
                origin.clone(),
                &key,
                sequence,
                100,
                vec![LinkMetric {
                    node: peer_id.clone(),
                    cost: 1,
                    inner_mtu: 1200,
                }],
            )
        };
        let mut topology = Topology::default();
        topology.apply(advertisement(1), 1).unwrap();
        // Exercise the independent stored-neighbor counter without creating
        // a physically unencodable Snapshot that the new byte cap must reject.
        topology.neighbor_count = MAX_TOPOLOGY_NEIGHBORS;
        let unrelated = crate::identity::generate();
        let unrelated_lsa = LinkStateAdvertisement::new(
            node_id(&unrelated.verifying_key()),
            &unrelated,
            1,
            100,
            vec![LinkMetric {
                node: peer_id.clone(),
                cost: 1,
                inner_mtu: 1200,
            }],
        );
        assert_eq!(
            topology.apply(unrelated_lsa, 1),
            Err(TopologyError::Capacity)
        );
        assert!(topology.apply(advertisement(2), 1).unwrap());
        assert!(topology.apply(advertisement(3), 1).unwrap());
        assert_eq!(
            topology.apply(advertisement(1), 1),
            Err(TopologyError::Replay)
        );
        let enlarged = LinkStateAdvertisement::new(
            origin.clone(),
            &key,
            4,
            100,
            vec![
                LinkMetric {
                    node: peer_id.clone(),
                    cost: 1,
                    inner_mtu: 1200,
                },
                LinkMetric {
                    node: node_id(&unrelated.verifying_key()),
                    cost: 1,
                    inner_mtu: 1200,
                },
            ],
        );
        assert_eq!(topology.apply(enlarged, 1), Err(TopologyError::Capacity));
    }

    #[test]
    fn duplicate_neighbors_and_snapshot_admission_fail_atomically() {
        let key = crate::identity::generate();
        let peer = crate::identity::generate();
        let origin = node_id(&key.verifying_key());
        let peer_id = node_id(&peer.verifying_key());
        let edge = || LinkMetric {
            node: peer_id.clone(),
            cost: 1,
            inner_mtu: 1200,
        };
        let mut topology = Topology::default();
        assert_eq!(
            topology.apply(
                LinkStateAdvertisement::new(origin.clone(), &key, 1, 100, vec![edge(), edge()],),
                1,
            ),
            Err(TopologyError::DuplicateNeighbor)
        );
        assert!(topology.advertisements.is_empty());
        let valid = LinkStateAdvertisement::new(origin, &key, 1, 100, vec![]);
        topology.neighbor_count = MAX_TOPOLOGY_NEIGHBORS;
        assert_eq!(
            topology.apply_snapshot(
                vec![valid, {
                    let peer_key = crate::identity::generate();
                    LinkStateAdvertisement::new(
                        node_id(&peer_key.verifying_key()),
                        &peer_key,
                        1,
                        100,
                        vec![edge()],
                    )
                }],
                1
            ),
            Err(TopologyError::Capacity)
        );
        assert!(topology.advertisements.is_empty());
        assert_eq!(topology.neighbor_count, MAX_TOPOLOGY_NEIGHBORS);
    }

    #[test]
    fn dense_constrained_search_has_a_fixed_work_bound() {
        let keys = (0..22)
            .map(|_| crate::identity::generate())
            .collect::<Vec<_>>();
        let ids = keys
            .iter()
            .map(|key| node_id(&key.verifying_key()))
            .collect::<Vec<_>>();
        let mut topology = Topology::default();
        for (index, key) in keys.iter().enumerate() {
            let neighbors = ids
                .iter()
                .skip(index + 1)
                .map(|node| LinkMetric {
                    node: node.clone(),
                    cost: 1,
                    inner_mtu: 1200,
                })
                .collect();
            topology
                .apply(
                    LinkStateAdvertisement::new(ids[index].clone(), key, 1, 100, neighbors),
                    1,
                )
                .unwrap();
        }
        assert!(
            topology
                .best_path(
                    &ids[0],
                    ids.last().unwrap(),
                    &PathConstraint {
                        require_via: vec![node_id(&crate::identity::generate().verifying_key())],
                        ..Default::default()
                    },
                    1,
                )
                .is_none()
        );
    }

    #[test]
    fn dijkstra_keeps_longer_cheap_paths_from_hiding_feasible_short_paths() {
        let source_key = crate::identity::generate();
        let middle_key = crate::identity::generate();
        let next_key = crate::identity::generate();
        let destination_key = crate::identity::generate();
        let source = node_id(&source_key.verifying_key());
        let middle = node_id(&middle_key.verifying_key());
        let next = node_id(&next_key.verifying_key());
        let destination = node_id(&destination_key.verifying_key());
        let mut topology = Topology::default();
        for (key, origin, neighbors) in [
            (
                &source_key,
                source.clone(),
                vec![
                    LinkMetric {
                        node: next.clone(),
                        cost: 10,
                        inner_mtu: 1200,
                    },
                    LinkMetric {
                        node: middle.clone(),
                        cost: 1,
                        inner_mtu: 1200,
                    },
                ],
            ),
            (
                &middle_key,
                middle.clone(),
                vec![LinkMetric {
                    node: next.clone(),
                    cost: 1,
                    inner_mtu: 1200,
                }],
            ),
            (
                &next_key,
                next.clone(),
                vec![LinkMetric {
                    node: destination.clone(),
                    cost: 1,
                    inner_mtu: 1200,
                }],
            ),
        ] {
            topology
                .apply(
                    LinkStateAdvertisement::new(origin, key, 1, 100, neighbors),
                    1,
                )
                .unwrap();
        }
        let path = topology
            .best_path(
                &source,
                &destination,
                &PathConstraint {
                    max_hops: Some(2),
                    ..Default::default()
                },
                1,
            )
            .expect("the feasible direct path must not be hidden by a cheaper longer path");
        assert_eq!(path.nodes, vec![source, next, destination]);
        assert_eq!(path.cost, 11);
    }

    #[test]
    fn path_constraints_validate_hops_and_waypoints() {
        assert!(PathConstraint::default().validate().is_ok());
        for max_hops in [Some(0), Some(crate::circuit::MAX_OPEN_PATH_HOPS)] {
            assert!(
                PathConstraint {
                    max_hops,
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
        assert!(
            PathConstraint {
                prefer_via: vec!["duplicate".into(), "duplicate".into()],
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn lsa_admission_enforces_snapshot_wire_budget_without_rejecting_renewal() {
        let key = crate::identity::generate();
        let local_origin = node_id(&key.verifying_key());
        let neighbors = (0..=MAX_NEIGHBORS_PER_LSA)
            .map(|index| LinkMetric {
                node: format!("{index:032x}"),
                cost: 1,
                inner_mtu: 1280,
            })
            .filter(|metric| metric.node != local_origin)
            .take(MAX_NEIGHBORS_PER_LSA)
            .collect::<Vec<_>>();
        let mut topology = Topology::default();
        topology
            .insert_local(LinkStateAdvertisement::new(
                local_origin.clone(),
                &key,
                1,
                100,
                neighbors.clone(),
            ))
            .unwrap();
        for origin in 2048..MAX_TOPOLOGY_LSAS + 2048 {
            let origin = format!("{origin:032x}");
            if origin == local_origin {
                continue;
            }
            let advertisement =
                LinkStateAdvertisement::new(origin, &key, 1, 100, neighbors.clone());
            if topology.insert_local(advertisement).is_err() {
                break;
            }
        }
        assert!(!topology.advertisements.is_empty());
        assert!(topology.advertisements.len() < MAX_TOPOLOGY_LSAS);
        assert!(topology.neighbor_count <= MAX_TOPOLOGY_NEIGHBORS);
        assert!(
            snapshot_wire_bytes(topology.active_advertisements(1).iter())
                <= MAX_TOPOLOGY_SNAPSHOT_BYTES
        );
        assert_eq!(
            topology.insert_local(LinkStateAdvertisement::new(
                format!("{:032x}", MAX_TOPOLOGY_LSAS + 2048),
                &key,
                1,
                100,
                neighbors.clone(),
            )),
            Err(TopologyError::Capacity)
        );
        topology
            .apply(
                LinkStateAdvertisement::new(local_origin, &key, 2, 101, neighbors),
                1,
            )
            .unwrap();
    }

    #[test]
    fn local_lsa_enforces_the_same_per_lsa_neighbor_limit_as_remote_admission() {
        let key = crate::identity::generate();
        let origin = node_id(&key.verifying_key());
        let neighbors = (0..=MAX_NEIGHBORS_PER_LSA)
            .map(|index| LinkMetric {
                node: format!("{index:032x}"),
                cost: 1,
                inner_mtu: 1200,
            })
            .collect::<Vec<_>>();
        let mut topology = Topology::default();
        topology
            .insert_local(LinkStateAdvertisement::new(
                origin.clone(),
                &key,
                1,
                100,
                neighbors[..MAX_NEIGHBORS_PER_LSA].to_vec(),
            ))
            .unwrap();
        let generation = topology.generation();
        let capacity_entries = topology.capacity_generations.len();
        let neighbor_count = topology.neighbor_count;
        let before = topology.active_advertisements(1);
        assert_eq!(
            topology.insert_local(LinkStateAdvertisement::new(origin, &key, 2, 100, neighbors)),
            Err(TopologyError::Capacity)
        );
        assert_eq!(topology.generation(), generation);
        assert_eq!(topology.capacity_generations.len(), capacity_entries);
        assert_eq!(topology.neighbor_count, neighbor_count);
        assert_eq!(topology.active_advertisements(1), before);
    }

    #[test]
    fn default_cost_is_one() {
        assert_eq!(default_cost(), 1);
    }

    #[test]
    fn unchanged_lsa_refresh_fans_out_without_waking_reconciliation() {
        let key = crate::identity::generate();
        let origin = node_id(&key.verifying_key());
        let mut topology = Topology::default();
        let first = LinkStateAdvertisement::new(origin.clone(), &key, 1, 100, vec![]);
        let refreshed = LinkStateAdvertisement::new(origin, &key, 2, 100, vec![]);
        let result = topology.apply_snapshot(vec![first], 1).unwrap();
        assert_eq!(result.fanout.len(), 1);
        assert!(result.generation_changed);
        let generation = topology.generation();
        let result = topology.apply_snapshot(vec![refreshed], 1).unwrap();
        assert_eq!(result.fanout.len(), 1);
        assert!(!result.generation_changed);
        assert_eq!(topology.generation(), generation);
    }
}
