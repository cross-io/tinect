use crate::{
    control::ControlKind,
    identity::NodeId,
    link::{LinkDirectory, LinkDirectoryRef, LinkHandle, LinkRef},
    policy::TransitPolicy,
    wire::{self, Reader, Writer},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::RwLock;

pub mod lease;

/// Traffic refreshes the lease far more often than the 12-hour deadline needs
/// it.  Throttling the deadline rewrite keeps authenticated DATA out of the
/// data-plane writer lock: the fast path below only takes a read lock.
pub fn circuit_lease() -> Duration {
    crate::timing::active().circuit_lease
}

pub fn circuit_renew_interval() -> Duration {
    crate::timing::active().circuit_renew_interval
}

fn lease_refresh_throttle_millis() -> u64 {
    crate::timing::active()
        .lease_refresh_throttle
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

/// Process-local monotonic clock used for lock-free lease refresh throttling.
static MONOTONIC_EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// Backdates the process-wide monotonic epoch used by lease-refresh
/// throttling for deterministic renewal tests. If the clock has already been
/// initialized, this is a no-op because `OnceLock` cannot be reset.
#[cfg(test)]
pub(crate) fn backdate_monotonic_epoch() {
    let _ = MONOTONIC_EPOCH.get_or_init(|| Instant::now() - Duration::from_secs(3600));
}

fn monotonic_millis() -> u64 {
    MONOTONIC_EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

/// An indexed deadline heap.  A circuit owns at most one deadline, which is
/// adjusted in place when authenticated traffic refreshes its lease.  This
/// keeps scheduling state bounded by live circuits rather than packet rate.
#[derive(Default)]
struct LeaseDeadlines {
    heap: Vec<LeaseDeadline>,
    positions: HashMap<LeaseKey, usize>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct LeaseKey {
    incoming_instance: u64,
    circuit_id: CircuitId,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LeaseDeadline {
    at: Instant,
    key: LeaseKey,
    generation: u64,
}
impl LeaseDeadlines {
    fn insert_or_reset(&mut self, key: LeaseKey, at: Instant, generation: u64) {
        if let Some(&index) = self.positions.get(&key) {
            self.heap[index].at = at;
            self.heap[index].generation = generation;
            self.reheap(index);
            return;
        }
        let index = self.heap.len();
        self.heap.push(LeaseDeadline {
            at,
            key,
            generation,
        });
        self.positions.insert(key, index);
        self.sift_up(index);
    }

    fn remove(&mut self, key: LeaseKey) -> bool {
        let Some(index) = self.positions.remove(&key) else {
            return false;
        };
        let last = self.heap.len() - 1;
        self.heap.swap(index, last);
        let removed = self.heap.pop().expect("deadline index is valid");
        debug_assert_eq!(removed.key, key);
        if index < self.heap.len() {
            self.positions.insert(self.heap[index].key, index);
            self.reheap(index);
        }
        true
    }

    fn next(&self) -> Option<Instant> {
        self.heap.first().map(|entry| entry.at)
    }

    fn pop_due(&mut self, now: Instant) -> Vec<LeaseDeadline> {
        let mut due = Vec::new();
        while self.heap.first().is_some_and(|entry| entry.at <= now) {
            let deadline = self.heap[0];
            let removed = self.remove(deadline.key);
            debug_assert!(removed);
            due.push(deadline);
        }
        due
    }

    fn reheap(&mut self, index: usize) {
        if index > 0 && self.heap[index].at < self.heap[(index - 1) / 2].at {
            self.sift_up(index);
        } else {
            self.sift_down(index);
        }
    }

    fn sift_up(&mut self, mut index: usize) {
        while index > 0 {
            let parent = (index - 1) / 2;
            if self.heap[parent].at <= self.heap[index].at {
                break;
            }
            self.swap(index, parent);
            index = parent;
        }
    }

    fn sift_down(&mut self, mut index: usize) {
        loop {
            let left = index * 2 + 1;
            let right = left + 1;
            let Some(mut smallest) = (left < self.heap.len()).then_some(left) else {
                return;
            };
            if right < self.heap.len() && self.heap[right].at < self.heap[left].at {
                smallest = right;
            }
            if self.heap[index].at <= self.heap[smallest].at {
                return;
            }
            self.swap(index, smallest);
            index = smallest;
        }
    }

    fn swap(&mut self, left: usize, right: usize) {
        self.heap.swap(left, right);
        self.positions.insert(self.heap[left].key, left);
        self.positions.insert(self.heap[right].key, right);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CircuitId(pub [u8; 16]);
#[derive(Debug, Clone)]
pub struct CircuitOpen {
    pub source: NodeId,
    pub destination: NodeId,
    pub path: Vec<NodeId>,
}

#[derive(Debug, Clone)]
pub struct OpenRequest {
    pub source: NodeId,
    pub destination: NodeId,
    pub path: Vec<NodeId>,
    /// Opaque, end-to-end circuit identifier used by relays for forwarding.
    pub circuit_id: CircuitId,
    pub ephemeral_public_key: [u8; 32],
    pub public_key: VerifyingKey,
    pub signature: Signature,
}
impl OpenRequest {
    pub fn new(
        source: NodeId,
        source_key: &SigningKey,
        destination: NodeId,
        path: Vec<NodeId>,
        circuit_id: CircuitId,
        ephemeral_public_key: [u8; 32],
    ) -> Self {
        let mut request = Self {
            source,
            destination,
            path,
            circuit_id,
            ephemeral_public_key,
            public_key: source_key.verifying_key(),
            signature: Signature::from_bytes(&[0; 64]),
        };
        request.signature = source_key.sign(&request.signing_bytes());
        request
    }
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Writer::new();
        // The wire kind is part of the OPEN transcript. Source and
        // destination are derived from the authenticated key and path; local
        // routing policy is intentionally kept out of the signed wire object.
        out.u8(ControlKind::Open as u8);
        out.raw(&self.circuit_id.0);
        out.raw(&self.ephemeral_public_key);
        out.raw(self.public_key.as_bytes());
        out.u16(u16::try_from(self.path.len()).expect("path fits wire"));
        for node in &self.path {
            out.raw(node.as_bytes());
        }
        out.finish()
    }
    pub fn encode_body(&self) -> Vec<u8> {
        let mut out = Writer::new();
        out.raw(&self.signing_bytes());
        out.raw(&self.signature.to_bytes());
        out.finish()
    }
    pub fn decode_body(bytes: &[u8]) -> Result<Self, wire::Error> {
        let mut input = Reader::new(bytes);
        if input.u8()? != ControlKind::Open as u8 {
            return Err(wire::Error::Invalid("OPEN domain"));
        }
        let circuit_id = CircuitId(input.raw()?);
        let ephemeral_public_key = input.raw()?;
        let public_key = crate::identity::read_public_key(&mut input)?;
        let count = usize::from(input.u16()?);
        if count == 0 || count > MAX_OPEN_PATH_HOPS {
            // Fail closed at wire-parse time; the `verify`/`validate_open`
            // bounds report `InvalidPath`.
            return Err(wire::Error::Invalid("OPEN path length"));
        }
        let mut path = Vec::with_capacity(count);
        for _ in 0..count {
            path.push(NodeId::from_bytes(input.raw()?));
        }
        let signature = Signature::from_bytes(&input.raw()?);
        input.finish()?;
        let destination = *path
            .last()
            .ok_or(wire::Error::Invalid("OPEN path length"))?;
        Ok(Self {
            source: NodeId::of(&public_key),
            destination,
            path,
            circuit_id,
            ephemeral_public_key,
            public_key,
            signature,
        })
    }
    pub fn verify(&self) -> Result<(), CircuitError> {
        crate::identity::verify(&self.public_key, &self.signing_bytes(), &self.signature)
            .map_err(|e| CircuitError::Signature(e.to_string()))?;
        if self.source != NodeId::of(&self.public_key) {
            return Err(CircuitError::Signature(
                "source identity does not match public key".into(),
            ));
        }
        if self.path.len() > MAX_OPEN_PATH_HOPS {
            return Err(CircuitError::InvalidPath);
        }
        if self.path.first() != Some(&self.source) || self.path.last() != Some(&self.destination) {
            return Err(CircuitError::InvalidPath);
        }
        Ok(())
    }
    pub fn as_open(&self) -> CircuitOpen {
        CircuitOpen {
            source: self.source,
            destination: self.destination,
            path: self.path.clone(),
        }
    }
    pub fn forwarded(&self) -> Result<Self, CircuitError> {
        // The request is signed end-to-end. The ordered path establishes the
        // next hop at every relay, so forwarding is an idempotent clone.
        Ok(self.clone())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CircuitError {
    #[error("invalid path")]
    InvalidPath,
    #[error("transit denied")]
    Denied,
    #[error("manual path override denied")]
    ManualPathDenied,
    #[error("invalid source signature: {0}")]
    Signature(String),
    #[error("OPEN arrived from a peer that is not its declared previous hop")]
    UnexpectedPreviousHop,
    #[error("CircuitId is already bound to different OPEN fields")]
    Rebinding,
    #[error("circuit authorization capacity exceeded")]
    Capacity,
    #[error("renewal counter is older than the accepted renewal")]
    StaleRenewal,
}
pub fn validate_open(
    open: &CircuitOpen,
    here: &NodeId,
    transit: &TransitPolicy,
) -> Result<(), CircuitError> {
    if open.path.len() < 2 || open.path.len() > MAX_OPEN_PATH_HOPS {
        return Err(CircuitError::InvalidPath);
    }
    let pos = open
        .path
        .iter()
        .position(|n| n == here)
        .ok_or(CircuitError::InvalidPath)?;
    if open.path.first() != Some(&open.source)
        || open.path.last() != Some(&open.destination)
        || open.path.iter().filter(|n| *n == here).count() != 1
    {
        return Err(CircuitError::InvalidPath);
    }
    if pos > 0 && pos + 1 < open.path.len() && !transit.permits(&open.source) {
        return Err(CircuitError::Denied);
    }
    Ok(())
}

/// Enforces a local manual override for locally originated and transit
/// circuits. A relay compares only the suffix from itself, so `[relay, exit]`
/// also authorizes `source -> relay -> exit`.
pub fn validate_manual_path(
    open: &CircuitOpen,
    here: &NodeId,
    paths: &BTreeMap<NodeId, Vec<Vec<NodeId>>>,
) -> Result<(), CircuitError> {
    let Some(allowed) = paths.get(&open.destination) else {
        return Ok(());
    };
    let position = open
        .path
        .iter()
        .position(|node| node == here)
        .ok_or(CircuitError::InvalidPath)?;
    allowed
        .iter()
        .any(|path| path.as_slice() == &open.path[position..])
        .then_some(())
        .ok_or(CircuitError::ManualPathDenied)
}
#[derive(Default)]
pub struct LabelTable {
    forwards: HashMap<CircuitId, RelayBinding>,
}
pub type RelayLabelTables =
    Arc<parking_lot::RwLock<HashMap<u64, Arc<parking_lot::RwLock<LabelTable>>>>>;

const MAX_CIRCUIT_AUTHORIZATIONS: usize = 4096;
const MAX_LABEL_BINDINGS: usize = 4096;

/// Authorizations installed only after a signed OPEN reaches its final node.
/// A data frame must arrive on the same authenticated Link instance and carry
/// the same label and source public key.  This prevents a configured peer
/// from injecting a frame directly into an exit without a circuit.
#[derive(Clone, Default)]
pub struct CircuitAuthorizations {
    allowed: Arc<RwLock<HashMap<(u64, CircuitId), VerifyingKey>>>,
}

impl CircuitAuthorizations {
    pub async fn install(
        &self,
        link_instance: u64,
        circuit_id: CircuitId,
        source_key: VerifyingKey,
    ) -> Result<(), CircuitError> {
        let mut allowed = self.allowed.write().await;
        if !allowed.contains_key(&(link_instance, circuit_id))
            && allowed.len() >= MAX_CIRCUIT_AUTHORIZATIONS
        {
            return Err(CircuitError::Capacity);
        }
        allowed.insert((link_instance, circuit_id), source_key);
        Ok(())
    }

    pub async fn permits(
        &self,
        link_instance: u64,
        circuit_id: CircuitId,
        source_key: &VerifyingKey,
    ) -> bool {
        self.allowed
            .read()
            .await
            .get(&(link_instance, circuit_id))
            .is_some_and(|expected| expected == source_key)
    }

    pub async fn remove_link(&self, link_instance: u64) {
        self.allowed
            .write()
            .await
            .retain(|(instance, _), _| *instance != link_instance);
    }
    pub async fn remove(&self, link_instance: u64, circuit_id: CircuitId) {
        self.allowed
            .write()
            .await
            .remove(&(link_instance, circuit_id));
    }
}

struct CircuitBinding {
    source: NodeId,
    destination: NodeId,
    path: Vec<NodeId>,
    public_key: VerifyingKey,
    ephemeral_public_key: [u8; 32],
    outgoing: Option<LinkRef>,
    renewal_counter: u64,
    close_counter: u64,
    lease_deadline: Instant,
    lease_generation: u64,
    last_refresh_millis: AtomicU64,
}

#[derive(Default)]
struct BindingState {
    bindings: HashMap<(u64, CircuitId), CircuitBinding>,
    deadlines: LeaseDeadlines,
}
impl Clone for CircuitBinding {
    fn clone(&self) -> Self {
        Self {
            source: self.source,
            destination: self.destination,
            path: self.path.clone(),
            public_key: self.public_key,
            ephemeral_public_key: self.ephemeral_public_key,
            outgoing: self.outgoing.clone(),
            renewal_counter: self.renewal_counter,
            close_counter: self.close_counter,
            lease_deadline: self.lease_deadline,
            lease_generation: self.lease_generation,
            last_refresh_millis: AtomicU64::new(self.last_refresh_millis.load(Ordering::Relaxed)),
        }
    }
}
impl CircuitBinding {
    fn matches(&self, request: &OpenRequest) -> bool {
        self.source == request.source
            && self.destination == request.destination
            && self.path == request.path
            && self.public_key == request.public_key
            && self.ephemeral_public_key == request.ephemeral_public_key
    }
}

/// OPEN admission policy. It is derived from configuration once and never
/// changes for the lifetime of a Router.
#[derive(Default)]
pub struct RouterPolicy {
    pub transit: TransitPolicy,
    /// Peers allowed to hand this node transit circuits from unknown sources.
    pub relay_permissions: HashMap<NodeId, bool>,
    /// Sources whose transit circuits are relayed from any previous hop.
    pub known_sources: HashSet<NodeId>,
    /// Manual path overrides by destination; see `validate_manual_path`.
    pub paths: BTreeMap<NodeId, Vec<Vec<NodeId>>>,
}

pub struct Router {
    pub local: NodeId,
    policy: RouterPolicy,
    links: LinkDirectoryRef,
    authorizations: CircuitAuthorizations,
    relay_labels: RelayLabelTables,
    secure_dataplane: bool,
    binding_state: Arc<parking_lot::RwLock<BindingState>>,
    relay_commit: Arc<parking_lot::RwLock<()>>,
    closed: Arc<parking_lot::RwLock<HashSet<(u64, CircuitId)>>>,
    lease_notify: Arc<tokio::sync::Notify>,
}
/// Upper bound for OPEN path hops. Wire `count` is a `u16`, but paths are
/// short node lists; bounding decode/verify/validate together prevents a
/// ~4k-hop path from amplifying per-relay clone/forward work.
pub const MAX_OPEN_PATH_HOPS: usize = 16;
/// Upper bound for authenticated-close tombstones per router. `closed` is
/// only pruned on `remove_bindings`, so an unbounded set is a RAM DoS via
/// sequential open/close on one Link.
pub const MAX_CLOSED_BINDINGS: usize = 4096;

/// Records an authenticated teardown so a late duplicate OPEN/CLOSE for the
/// same `(incoming, circuit)` cannot resurrect the binding. The set is
/// bounded: at capacity one tombstone is evicted before insert, so
/// sequential open/close on one Link cannot grow memory without bound.
/// Eviction prefers a tombstone from the same incoming Link, keeping a
/// churning link's pressure off other links' tombstones.
fn insert_closed_tombstone(
    closed: &Arc<parking_lot::RwLock<HashSet<(u64, CircuitId)>>>,
    key: (u64, CircuitId),
) {
    let mut guard = closed.write();
    if guard.len() >= MAX_CLOSED_BINDINGS
        && !guard.contains(&key)
        && let Some(victim) = guard
            .iter()
            .find(|(incoming, _)| *incoming == key.0)
            .or_else(|| guard.iter().next())
            .copied()
    {
        guard.remove(&victim);
    }
    guard.insert(key);
}
#[derive(Clone)]
pub struct RelayBinding {
    pub circuit_id: CircuitId,
    pub outgoing: LinkRef,
}

/// An authenticated rejection that already reclaimed its exact relay state.
pub struct RejectedRelay {
    pub incoming_instance: u64,
    pub previous: Option<LinkRef>,
    pub circuit_id: CircuitId,
}

/// A binding that was authenticated and removed by `CircuitClose`.  The
/// optional next hop is absent at the exit, but every successful close must
/// still release its local receiver session.
pub struct ClosedBinding {
    pub outgoing: Option<RelayBinding>,
}
#[derive(Debug, Error)]
pub enum RouterError {
    #[error(transparent)]
    Circuit(#[from] CircuitError),
    #[error("next hop {0} is not connected")]
    MissingNextHop(NodeId),
}
impl Router {
    pub fn new<L>(local: NodeId, policy: RouterPolicy, links: L) -> Self
    where
        L: LinkDirectory + 'static,
    {
        Self {
            local,
            policy,
            links: Arc::new(links),
            authorizations: CircuitAuthorizations::default(),
            relay_labels: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            secure_dataplane: false,
            binding_state: Arc::new(parking_lot::RwLock::new(BindingState::default())),
            relay_commit: Arc::new(parking_lot::RwLock::new(())),
            closed: Arc::new(parking_lot::RwLock::new(HashSet::new())),
            lease_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }
    pub fn authorizations(&self) -> CircuitAuthorizations {
        self.authorizations.clone()
    }
    pub fn relay_labels(&self) -> RelayLabelTables {
        self.relay_labels.clone()
    }
    pub fn relay_labels_for(&self, link_instance: u64) -> Arc<parking_lot::RwLock<LabelTable>> {
        self.relay_labels
            .write()
            .entry(link_instance)
            .or_default()
            .clone()
    }
    /// Commit both relay directions only while their exact binding and Links
    /// are still live. Link teardown uses the same commit gate below.
    pub fn install_relay_open(
        &self,
        incoming: LinkRef,
        binding: &RelayBinding,
    ) -> Result<(), CircuitError> {
        let _commit = self.relay_commit.write();
        let current = self
            .binding_state
            .read()
            .bindings
            .get(&(incoming.instance(), binding.circuit_id))
            .and_then(|current| current.outgoing.clone());
        if current.as_ref().map(|link| link.instance()) != Some(binding.outgoing.instance())
            || current.is_none_or(|link| link.is_closed())
            || incoming.is_closed()
        {
            return Err(CircuitError::Rebinding);
        }
        if self
            .closed
            .read()
            .contains(&(incoming.instance(), binding.circuit_id))
        {
            return Err(CircuitError::Rebinding);
        }
        let conflicting_reverse = self
            .relay_labels
            .read()
            .get(&binding.outgoing.instance())
            .and_then(|table| table.read().forward(binding.circuit_id))
            .is_some_and(|existing| existing.outgoing.instance() != incoming.instance());
        if conflicting_reverse {
            return Err(CircuitError::Rebinding);
        }
        let forward = self.relay_labels_for(incoming.instance());
        forward
            .write()
            .install(binding.circuit_id, binding.outgoing.clone())?;
        let reverse = self.relay_labels_for(binding.outgoing.instance());
        if let Err(error) = reverse.write().install(binding.circuit_id, incoming) {
            forward.write().remove(binding.circuit_id);
            return Err(error);
        }
        Ok(())
    }

    /// Atomically reclaim all state pointing at a closing Link before
    /// best-effort CircuitBroken feedback is emitted by the caller.
    pub fn remove_link(&self, link_instance: u64) -> Vec<(u64, CircuitId)> {
        let _commit = self.relay_commit.write();
        self.remove_relay_labels(link_instance);
        self.remove_relay_labels_for_outgoing(link_instance);
        self.remove_bindings(link_instance)
    }

    pub fn remove_relay_labels(&self, link_instance: u64) {
        let mut tables = self.relay_labels.write();
        tables.remove(&link_instance);
        // A relay table is keyed by the incoming Link, but each binding also
        // owns an outgoing Link.  When the outgoing Link reconnects, remove
        // those bindings too; otherwise an old Circuit can keep forwarding
        // DATAGRAMs into the closed connection and poison the new session.
        for table in tables.values() {
            table.write().remove_outgoing(link_instance);
        }
    }

    pub fn remove_relay_labels_for_outgoing(&self, link_instance: u64) {
        let tables = self.relay_labels.write();
        for table in tables.values() {
            table.write().remove_outgoing(link_instance);
        }
    }
    pub fn remove_bindings(&self, link_instance: u64) -> Vec<(u64, CircuitId)> {
        let mut state = self.binding_state.write();
        let keys = state
            .bindings
            .iter()
            .filter_map(|(key, binding)| {
                (key.0 != link_instance
                    && binding
                        .outgoing
                        .as_ref()
                        .is_some_and(|link| link.instance() == link_instance))
                .then_some(*key)
            })
            .collect::<Vec<_>>();
        let broken: Vec<(u64, CircuitId)> = keys
            .iter()
            .filter_map(|key| state.bindings.remove(key).map(|_| (key.0, key.1)))
            .collect();
        let removed_incoming = state
            .bindings
            .keys()
            .filter(|(incoming, _)| *incoming == link_instance)
            .copied()
            .collect::<Vec<_>>();
        state
            .bindings
            .retain(|(incoming, _), _| *incoming != link_instance);
        for (incoming_instance, circuit_id) in &broken {
            state.deadlines.remove(LeaseKey {
                incoming_instance: *incoming_instance,
                circuit_id: *circuit_id,
            });
        }
        for (incoming_instance, circuit_id) in removed_incoming {
            state.deadlines.remove(LeaseKey {
                incoming_instance,
                circuit_id,
            });
        }
        drop(state);
        self.closed
            .write()
            .retain(|(incoming, _)| *incoming != link_instance);
        broken
    }

    /// Abort a relay OPEN after its binding has been installed but before the
    /// circuit lifecycle has completed. This is deliberately separate from
    /// authenticated CLOSE: the source may not have received an ACK yet, so
    /// there is no source-signed CLOSE that can authenticate this cleanup.
    /// Only relay bindings are removed; an exit authorization is never
    /// mistaken for a transit binding.
    pub async fn abort_relay_binding(
        &self,
        incoming_instance: u64,
        circuit_id: CircuitId,
    ) -> Option<RelayBinding> {
        let outgoing = {
            let mut state = self.binding_state.write();
            let binding = state.bindings.get(&(incoming_instance, circuit_id))?;
            let outgoing = binding.outgoing.clone()?;
            let _binding = state
                .bindings
                .remove(&(incoming_instance, circuit_id))
                .expect("binding checked while holding state lock");
            state.deadlines.remove(LeaseKey {
                incoming_instance,
                circuit_id,
            });
            outgoing
        };
        // Abort is unauthenticated local cleanup (no source-signed CLOSE
        // exists yet), but the tombstone still prevents an immediate
        // re-OPEN of the same CircuitId with different path/key material
        // from resurrecting relay state the failure just removed.
        insert_closed_tombstone(&self.closed, (incoming_instance, circuit_id));
        self.authorizations
            .remove(incoming_instance, circuit_id)
            .await;
        if let Some(table) = self.relay_labels.read().get(&incoming_instance) {
            table.write().remove(circuit_id);
        }
        if let Some(table) = self.relay_labels.read().get(&outgoing.instance()) {
            table.write().remove(circuit_id);
        }
        Some(RelayBinding {
            circuit_id,
            outgoing,
        })
    }

    /// Abort the relay binding whose outgoing Link carried a failed or stale
    /// lifecycle message. The lookup is exact on Link instance and CircuitId,
    /// so a replacement Link cannot remove a newer binding.
    /// Authenticate a downstream rejection and reclaim its exact old relay
    /// state before the caller performs any fallible forwarding.
    pub async fn abort_relay_reject(
        &self,
        outgoing_instance: u64,
        circuit_id: CircuitId,
        public_key: &VerifyingKey,
    ) -> Result<Option<RejectedRelay>, CircuitError> {
        let signer = NodeId::of(public_key);
        let rejected = {
            let _commit = self.relay_commit.write();
            let state = self.binding_state.read();
            let candidates = state
                .bindings
                .iter()
                .filter(|((_, bound_circuit), binding)| {
                    *bound_circuit == circuit_id
                        && binding
                            .outgoing
                            .as_ref()
                            .is_some_and(|outgoing| outgoing.instance() == outgoing_instance)
                })
                .map(|((incoming_instance, _), binding)| {
                    let downstream = binding
                        .path
                        .iter()
                        .position(|node| node == &self.local)
                        .and_then(|position| binding.path.get(position + 1..));
                    (
                        downstream.is_some_and(|suffix| suffix.contains(&signer)),
                        *incoming_instance,
                    )
                })
                .collect::<Vec<_>>();
            drop(state);
            if candidates.is_empty() {
                return Ok(None);
            }
            let previous = self
                .relay_labels
                .read()
                .get(&outgoing_instance)
                .and_then(|table| {
                    table
                        .read()
                        .forward(circuit_id)
                        .map(|binding| binding.outgoing)
                })
                .ok_or(CircuitError::Rebinding)?;
            // The reverse label proves which OPEN has actually been installed.
            // An uninstalled duplicate neither authorizes nor suppresses a
            // rejection for that exact owner, and vice versa.
            let (authorized, incoming_instance) = candidates
                .into_iter()
                .find(|(_, incoming_instance)| *incoming_instance == previous.instance())
                .ok_or(CircuitError::Rebinding)?;
            if !authorized {
                return Err(CircuitError::Denied);
            }
            let mut state = self.binding_state.write();
            let current_outgoing = state
                .bindings
                .get(&(incoming_instance, circuit_id))
                .and_then(|binding| binding.outgoing.as_ref())
                .map(|outgoing| outgoing.instance());
            if current_outgoing != Some(outgoing_instance) {
                return Ok(None);
            }
            state
                .bindings
                .remove(&(incoming_instance, circuit_id))
                .expect("matched relay binding");
            state.deadlines.remove(LeaseKey {
                incoming_instance,
                circuit_id,
            });
            drop(state);
            insert_closed_tombstone(&self.closed, (incoming_instance, circuit_id));
            if let Some(table) = self.relay_labels.read().get(&incoming_instance) {
                table.write().remove(circuit_id);
            }
            if let Some(table) = self.relay_labels.read().get(&outgoing_instance) {
                table.write().remove(circuit_id);
            }
            Some(RejectedRelay {
                incoming_instance,
                previous: Some(previous),
                circuit_id,
            })
        };
        if let Some(rejected) = &rejected {
            self.authorizations
                .remove(rejected.incoming_instance, rejected.circuit_id)
                .await;
        }
        Ok(rejected)
    }

    pub async fn abort_relay_binding_from_outgoing(
        &self,
        outgoing_instance: u64,
        circuit_id: CircuitId,
    ) -> Option<RelayBinding> {
        let incoming_instance = self.binding_state.read().bindings.iter().find_map(
            |((incoming_instance, bound_circuit_id), binding)| {
                (*bound_circuit_id == circuit_id
                    && binding
                        .outgoing
                        .as_ref()
                        .is_some_and(|outgoing| outgoing.instance() == outgoing_instance))
                .then_some(*incoming_instance)
            },
        )?;
        self.abort_relay_binding(incoming_instance, circuit_id)
            .await
    }
    /// Abort an OPEN whose exact expected outgoing path may already have been
    /// removed by Link teardown. Label cleanup still runs for that path.
    pub async fn abort_relay_open(
        &self,
        incoming_instance: u64,
        circuit_id: CircuitId,
        outgoing_instance: u64,
    ) -> Option<RelayBinding> {
        let binding = {
            let _commit = self.relay_commit.write();
            let matches = self
                .binding_state
                .read()
                .bindings
                .get(&(incoming_instance, circuit_id))
                .is_none_or(|binding| {
                    binding
                        .outgoing
                        .as_ref()
                        .is_some_and(|outgoing| outgoing.instance() == outgoing_instance)
                });
            if !matches {
                return None;
            }
            let mut state = self.binding_state.write();
            let binding = state.bindings.remove(&(incoming_instance, circuit_id));
            if binding.is_some() {
                state.deadlines.remove(LeaseKey {
                    incoming_instance,
                    circuit_id,
                });
                insert_closed_tombstone(&self.closed, (incoming_instance, circuit_id));
            }
            drop(state);
            if let Some(table) = self.relay_labels.read().get(&incoming_instance) {
                let mut table = table.write();
                if table
                    .forward(circuit_id)
                    .is_none_or(|label| label.outgoing.instance() == outgoing_instance)
                {
                    table.remove(circuit_id);
                }
            }
            if let Some(table) = self.relay_labels.read().get(&outgoing_instance) {
                let mut table = table.write();
                if table
                    .forward(circuit_id)
                    .is_none_or(|label| label.outgoing.instance() == incoming_instance)
                {
                    table.remove(circuit_id);
                }
            }
            binding
        };
        if binding.is_some() {
            self.authorizations
                .remove(incoming_instance, circuit_id)
                .await;
        }
        binding.and_then(|binding| {
            binding.outgoing.map(|outgoing| RelayBinding {
                circuit_id,
                outgoing,
            })
        })
    }

    /// Refresh after authenticated DATA or a validated renewal.  Returns
    /// false if the binding has already been removed.
    ///
    /// Most packets arrive much faster than the lease granularity, so the
    /// per-packet caller only takes a read lock and an atomic load; the
    /// writer lock and deadline-heap update run at most once per configured
    /// lease refresh throttle per circuit.
    pub fn refresh_binding(&self, incoming_instance: u64, circuit_id: CircuitId) -> bool {
        let now = monotonic_millis();
        let last_refresh = {
            let state = self.binding_state.read();
            state
                .bindings
                .get(&(incoming_instance, circuit_id))
                .map(|binding| binding.last_refresh_millis.load(Ordering::Relaxed))
        };
        let Some(last_refresh) = last_refresh else {
            return false;
        };
        let throttle = lease_refresh_throttle_millis();
        if now.saturating_sub(last_refresh) < throttle {
            return true;
        }
        {
            let mut state = self.binding_state.write();
            let Some(binding) = state.bindings.get_mut(&(incoming_instance, circuit_id)) else {
                return false;
            };
            if now.saturating_sub(binding.last_refresh_millis.load(Ordering::Relaxed)) < throttle {
                return true;
            }
            binding.last_refresh_millis.store(now, Ordering::Relaxed);
            binding.lease_deadline = Instant::now() + circuit_lease();
            binding.lease_generation = binding.lease_generation.saturating_add(1);
            let deadline = binding.lease_deadline;
            let generation = binding.lease_generation;
            state.deadlines.insert_or_reset(
                LeaseKey {
                    incoming_instance,
                    circuit_id,
                },
                deadline,
                generation,
            );
        }
        self.lease_notify.notify_one();
        true
    }
    pub fn next_lease_deadline(&self) -> Option<Instant> {
        self.binding_state.read().deadlines.next()
    }
    pub async fn expire_due_bindings(&self, now: Instant) -> Vec<(u64, CircuitId)> {
        let expired_bindings = {
            let _commit = self.relay_commit.write();
            let expired_bindings = {
                let mut state = self.binding_state.write();
                let due = state.deadlines.pop_due(now);
                due.into_iter()
                    .filter_map(|deadline| {
                        let key = deadline.key;
                        let (lease_deadline, lease_generation) = state
                            .bindings
                            .get(&(key.incoming_instance, key.circuit_id))
                            .map(|binding| (binding.lease_deadline, binding.lease_generation))?;
                        if lease_generation != deadline.generation || lease_deadline > now {
                            state
                                .deadlines
                                .insert_or_reset(key, lease_deadline, lease_generation);
                            return None;
                        }
                        state
                            .bindings
                            .remove(&(key.incoming_instance, key.circuit_id))
                            .map(|binding| (key, binding))
                    })
                    .collect::<Vec<_>>()
            };
            for (key, binding) in &expired_bindings {
                // Keep binding invalidation and label removal atomic with a
                // concurrent final OPEN installation.
                insert_closed_tombstone(&self.closed, (key.incoming_instance, key.circuit_id));
                if let Some(table) = self.relay_labels.read().get(&key.incoming_instance) {
                    let mut table = table.write();
                    if table.forward(key.circuit_id).is_some_and(|label| {
                        binding.outgoing.as_ref().is_some_and(|outgoing| {
                            outgoing.instance() == label.outgoing.instance()
                        })
                    }) {
                        table.remove(key.circuit_id);
                    }
                }
                if let Some(outgoing) = &binding.outgoing
                    && let Some(table) = self.relay_labels.read().get(&outgoing.instance())
                {
                    let mut table = table.write();
                    if table
                        .forward(key.circuit_id)
                        .is_none_or(|label| label.outgoing.instance() == key.incoming_instance)
                    {
                        table.remove(key.circuit_id);
                    }
                }
            }
            expired_bindings
        };
        let mut expired = Vec::with_capacity(expired_bindings.len());
        for (key, _) in expired_bindings {
            self.authorizations
                .remove(key.incoming_instance, key.circuit_id)
                .await;
            expired.push((key.incoming_instance, key.circuit_id));
        }
        expired
    }
    pub async fn wait_for_lease_change(&self) {
        self.lease_notify.notified().await;
    }
    /// Remove one established binding and every capability derived from it.
    /// Callers must first authenticate the source-signed lifecycle message.
    pub async fn close_binding(
        &self,
        incoming_instance: u64,
        circuit_id: CircuitId,
        source_public_key: &VerifyingKey,
        counter: u64,
    ) -> Option<ClosedBinding> {
        let binding = {
            let mut state = self.binding_state.write();
            let binding = state.bindings.get(&(incoming_instance, circuit_id))?;
            if binding.public_key != *source_public_key || counter <= binding.close_counter {
                return None;
            }
            let binding = state
                .bindings
                .remove(&(incoming_instance, circuit_id))
                .expect("binding checked while holding state lock");
            state.deadlines.remove(LeaseKey {
                incoming_instance,
                circuit_id,
            });
            binding
        };
        insert_closed_tombstone(&self.closed, (incoming_instance, circuit_id));
        self.authorizations
            .remove(incoming_instance, circuit_id)
            .await;
        if let Some(table) = self.relay_labels.read().get(&incoming_instance) {
            table.write().remove(circuit_id);
        }
        if let Some(outgoing) = &binding.outgoing
            && let Some(table) = self.relay_labels.read().get(&outgoing.instance())
        {
            table.write().remove(circuit_id);
        }
        Some(ClosedBinding {
            outgoing: binding.outgoing.map(|outgoing| RelayBinding {
                circuit_id,
                outgoing,
            }),
        })
    }
    /// Validate and record a strictly monotonic source renewal. The returned
    /// link is the next hop for relays; `None` means this node is the exit.
    pub fn renew_binding(
        &self,
        incoming_instance: u64,
        circuit_id: CircuitId,
        source_public_key: &VerifyingKey,
        counter: u64,
    ) -> Result<Option<LinkRef>, CircuitError> {
        let mut state = self.binding_state.write();
        let binding = state
            .bindings
            .get_mut(&(incoming_instance, circuit_id))
            .ok_or(CircuitError::InvalidPath)?;
        if binding.public_key != *source_public_key {
            return Err(CircuitError::Rebinding);
        }
        // RFC-0046: a Renew with an older counter is idempotently ignored. It
        // must not be forwarded, re-ACKed, or rejected: the source's waiter
        // only accepts the exact counter it is waiting for, and a rejection
        // feedback here would wrongly revoke a still-healthy circuit.
        if counter < binding.renewal_counter {
            return Err(CircuitError::StaleRenewal);
        }
        let is_new = counter > binding.renewal_counter;
        binding.renewal_counter = binding.renewal_counter.max(counter);
        let outgoing = binding.outgoing.clone();
        if !is_new {
            return Ok(outgoing);
        }
        let now_millis = monotonic_millis();
        if now_millis.saturating_sub(binding.last_refresh_millis.load(Ordering::Relaxed))
            >= lease_refresh_throttle_millis()
        {
            binding
                .last_refresh_millis
                .store(now_millis, Ordering::Relaxed);
            binding.lease_deadline = Instant::now() + circuit_lease();
            binding.lease_generation = binding.lease_generation.saturating_add(1);
            let deadline = binding.lease_deadline;
            let generation = binding.lease_generation;
            state.deadlines.insert_or_reset(
                LeaseKey {
                    incoming_instance,
                    circuit_id,
                },
                deadline,
                generation,
            );
            self.lease_notify.notify_one();
        }
        Ok(outgoing)
    }
    pub async fn reverse_relay(
        &self,
        outgoing_instance: u64,
        circuit_id: CircuitId,
    ) -> Option<LinkRef> {
        let incoming_instance =
            self.relay_labels
                .read()
                .iter()
                .find_map(|(incoming_instance, table)| {
                    let binding = table.read().forward(circuit_id)?;
                    (binding.outgoing.instance() == outgoing_instance).then_some(*incoming_instance)
                });
        let incoming_instance = incoming_instance.or_else(|| {
            self.binding_state.read().bindings.iter().find_map(
                |((incoming_instance, bound_circuit_id), binding)| {
                    (*bound_circuit_id == circuit_id
                        && binding
                            .outgoing
                            .as_ref()
                            .is_some_and(|link| link.instance() == outgoing_instance))
                    .then_some(*incoming_instance)
                },
            )
        })?;
        self.links.by_instance(incoming_instance)
    }
    pub fn set_secure_dataplane(&mut self, enabled: bool) {
        self.secure_dataplane = enabled;
    }
    pub fn has_secure_dataplane(&self) -> bool {
        self.secure_dataplane
    }
    pub async fn handle_open(
        &self,
        incoming: &dyn LinkHandle,
        request: &OpenRequest,
    ) -> Result<Option<RelayBinding>, RouterError> {
        request.verify()?;
        validate_open(&request.as_open(), &self.local, &self.policy.transit)?;
        let position = request
            .path
            .iter()
            .position(|node| node == &self.local)
            .ok_or(CircuitError::InvalidPath)?;
        let transit = position > 0 && position + 1 < request.path.len();
        if transit
            && !self.policy.known_sources.contains(&request.source)
            && !self
                .policy
                .relay_permissions
                .get(&incoming.peer_identity())
                .copied()
                .unwrap_or(false)
        {
            return Err(RouterError::Circuit(CircuitError::Denied));
        }
        if position == 0 || request.path[position - 1] != incoming.peer_identity() {
            return Err(RouterError::Circuit(CircuitError::UnexpectedPreviousHop));
        }
        if let Some(binding) = self
            .binding_state
            .read()
            .bindings
            .get(&(incoming.instance(), request.circuit_id))
            .cloned()
        {
            if !binding.matches(request) {
                return Err(RouterError::Circuit(CircuitError::Rebinding));
            }
            return Ok(binding.outgoing.map(|outgoing| RelayBinding {
                circuit_id: request.circuit_id,
                outgoing,
            }));
        }
        if self
            .closed
            .read()
            .contains(&(incoming.instance(), request.circuit_id))
        {
            return Err(RouterError::Circuit(CircuitError::Rebinding));
        }
        validate_manual_path(&request.as_open(), &self.local, &self.policy.paths)?;
        if request.destination == self.local {
            self.authorizations
                .install(incoming.instance(), request.circuit_id, request.public_key)
                .await?;
            let deadline = Instant::now() + circuit_lease();
            {
                let mut state = self.binding_state.write();
                state.bindings.insert(
                    (incoming.instance(), request.circuit_id),
                    CircuitBinding {
                        source: request.source,
                        destination: request.destination,
                        path: request.path.clone(),
                        public_key: request.public_key,
                        ephemeral_public_key: request.ephemeral_public_key,
                        outgoing: None,
                        renewal_counter: 0,
                        close_counter: 0,
                        lease_deadline: deadline,
                        lease_generation: 1,
                        last_refresh_millis: AtomicU64::new(0),
                    },
                );
                state.deadlines.insert_or_reset(
                    LeaseKey {
                        incoming_instance: incoming.instance(),
                        circuit_id: request.circuit_id,
                    },
                    deadline,
                    1,
                );
            }
            self.lease_notify.notify_one();
            return Ok(None);
        }
        let next = *request
            .path
            .get(position + 1)
            .ok_or(CircuitError::InvalidPath)?;
        let outgoing: LinkRef = self
            .links
            .by_peer(next)
            .ok_or(RouterError::MissingNextHop(next))?;
        let deadline = Instant::now() + circuit_lease();
        {
            let mut state = self.binding_state.write();
            state.bindings.insert(
                (incoming.instance(), request.circuit_id),
                CircuitBinding {
                    source: request.source,
                    destination: request.destination,
                    path: request.path.clone(),
                    public_key: request.public_key,
                    ephemeral_public_key: request.ephemeral_public_key,
                    outgoing: Some(outgoing.clone()),
                    renewal_counter: 0,
                    close_counter: 0,
                    lease_deadline: deadline,
                    lease_generation: 1,
                    last_refresh_millis: AtomicU64::new(0),
                },
            );
            state.deadlines.insert_or_reset(
                LeaseKey {
                    incoming_instance: incoming.instance(),
                    circuit_id: request.circuit_id,
                },
                deadline,
                1,
            );
        }
        self.lease_notify.notify_one();
        Ok(Some(RelayBinding {
            circuit_id: request.circuit_id,
            outgoing,
        }))
    }
}
impl LabelTable {
    pub fn install(&mut self, circuit_id: CircuitId, link: LinkRef) -> Result<(), CircuitError> {
        if !self.forwards.contains_key(&circuit_id) && self.forwards.len() >= MAX_LABEL_BINDINGS {
            return Err(CircuitError::Capacity);
        }
        self.forwards.insert(
            circuit_id,
            RelayBinding {
                circuit_id,
                outgoing: link,
            },
        );
        Ok(())
    }
    pub fn forward(&self, circuit_id: CircuitId) -> Option<RelayBinding> {
        self.forwards.get(&circuit_id).cloned()
    }

    fn remove_outgoing(&mut self, link_instance: u64) {
        self.forwards
            .retain(|_, binding| binding.outgoing.instance() != link_instance);
    }
    pub fn remove(&mut self, circuit_id: CircuitId) {
        self.forwards.remove(&circuit_id);
    }
}
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{node, verifying_key};
    use parking_lot::Mutex;

    fn test_link(peer: impl Into<String>, identity: NodeId, instance: u64) -> LinkRef {
        Arc::new(crate::test_support::TestLink::new(peer, identity, instance))
    }

    struct TestDirectory {
        links: Vec<LinkRef>,
    }

    impl LinkDirectory for TestDirectory {
        fn by_peer(&self, peer_identity: NodeId) -> Option<LinkRef> {
            self.links
                .iter()
                .find(|link| link.peer_identity() == peer_identity)
                .cloned()
        }

        fn by_instance(&self, instance: u64) -> Option<LinkRef> {
            self.links
                .iter()
                .find(|link| link.instance() == instance)
                .cloned()
        }
    }

    fn install_test_binding(
        router: &Router,
        incoming_instance: u64,
        circuit_id: CircuitId,
        deadline: Instant,
        generation: u64,
    ) {
        let mut state = router.binding_state.write();
        state.bindings.insert(
            (incoming_instance, circuit_id),
            CircuitBinding {
                source: node("source"),
                destination: node("exit"),
                path: vec![node("source"), node("exit")],
                public_key: verifying_key("source-key"),
                ephemeral_public_key: [0; 32],
                outgoing: None,
                renewal_counter: 0,
                close_counter: 0,
                lease_deadline: deadline,
                lease_generation: generation,
                last_refresh_millis: AtomicU64::new(0),
            },
        );
        state.deadlines.insert_or_reset(
            LeaseKey {
                incoming_instance,
                circuit_id,
            },
            deadline,
            generation,
        );
    }

    #[test]
    fn lease_deadlines_reset_in_place_and_remove_cleanly() {
        let now = Instant::now();
        let id = CircuitId([1; 16]);
        let mut deadlines = LeaseDeadlines::default();
        let key = LeaseKey {
            incoming_instance: 7,
            circuit_id: id,
        };
        deadlines.insert_or_reset(key, now + Duration::from_secs(20), 1);
        deadlines.insert_or_reset(key, now + Duration::from_secs(10), 2);
        assert_eq!(deadlines.heap.len(), 1);
        assert_eq!(deadlines.next(), Some(now + Duration::from_secs(10)));
        let due = deadlines.pop_due(now + Duration::from_secs(10));
        assert_eq!(
            due,
            vec![LeaseDeadline {
                at: now + Duration::from_secs(10),
                key,
                generation: 2
            }]
        );
        assert!(deadlines.pop_due(now + Duration::from_secs(30)).is_empty());
        deadlines.insert_or_reset(key, now + Duration::from_secs(20), 3);
        assert!(deadlines.remove(key));
        assert!(deadlines.next().is_none());
    }

    #[tokio::test]
    async fn authorization_binds_link_circuit_and_source_and_is_removed_with_link() {
        let id = CircuitId([7; 16]);
        let authorizations = CircuitAuthorizations::default();
        authorizations
            .install(11, id, verifying_key("source-key"))
            .await
            .unwrap();
        assert!(
            authorizations
                .permits(11, id, &verifying_key("source-key"))
                .await
        );
        assert!(
            !authorizations
                .permits(12, id, &verifying_key("source-key"))
                .await
        );
        assert!(
            !authorizations
                .permits(11, CircuitId([8; 16]), &verifying_key("source-key"))
                .await
        );
        assert!(
            !authorizations
                .permits(11, id, &verifying_key("other-key"))
                .await
        );
        authorizations.remove_link(11).await;
        assert!(
            !authorizations
                .permits(11, id, &verifying_key("source-key"))
                .await
        );
    }

    #[tokio::test]
    async fn close_reclaims_binding_and_authorization_and_rejects_replay() {
        let router = Router::new(
            node("exit"),
            RouterPolicy::default(),
            Arc::new(Mutex::new(HashMap::new())),
        );
        let id = CircuitId([9; 16]);
        install_test_binding(&router, 11, id, Instant::now() + circuit_lease(), 1);
        router
            .authorizations()
            .install(11, id, verifying_key("source-key"))
            .await
            .unwrap();

        assert!(
            router
                .close_binding(11, id, &verifying_key("wrong-key"), 1)
                .await
                .is_none()
        );
        assert_eq!(router.binding_state.read().deadlines.heap.len(), 1);

        let closed = router
            .close_binding(11, id, &verifying_key("source-key"), 1)
            .await
            .expect("first valid close removes the binding");
        assert!(closed.outgoing.is_none());
        assert!(
            !router
                .authorizations()
                .permits(11, id, &verifying_key("source-key"))
                .await
        );
        assert!(router.next_lease_deadline().is_none());
        assert!(
            router
                .close_binding(11, id, &verifying_key("source-key"), 2)
                .await
                .is_none()
        );
    }

    #[test]
    fn refreshing_a_binding_does_not_accumulate_deadlines() {
        backdate_monotonic_epoch();
        let router = Router::new(
            node("exit"),
            RouterPolicy::default(),
            Arc::new(Mutex::new(HashMap::new())),
        );
        let id = CircuitId([11; 16]);
        install_test_binding(&router, 13, id, Instant::now() + circuit_lease(), 1);
        for _ in 0..10_000 {
            assert!(router.refresh_binding(13, id));
        }
        assert_eq!(router.binding_state.read().deadlines.heap.len(), 1);
    }

    #[test]
    fn renewal_authentication_is_monotonic_and_preserves_one_deadline() {
        backdate_monotonic_epoch();
        let router = Router::new(
            node("exit"),
            RouterPolicy::default(),
            Arc::new(Mutex::new(HashMap::new())),
        );
        let id = CircuitId([12; 16]);
        install_test_binding(&router, 14, id, Instant::now() + circuit_lease(), 1);

        assert!(matches!(
            router.renew_binding(14, id, &verifying_key("wrong-source-key"), 1),
            Err(CircuitError::Rebinding)
        ));
        assert!(
            router
                .renew_binding(14, id, &verifying_key("source-key"), 1)
                .expect("first authenticated renewal is accepted")
                .is_none()
        );
        assert!(
            router
                .renew_binding(14, id, &verifying_key("source-key"), 1)
                .expect("duplicate renewal is idempotent")
                .is_none()
        );
        assert!(matches!(
            router.renew_binding(14, id, &verifying_key("source-key"), 0),
            Err(CircuitError::StaleRenewal)
        ));
        let state = router.binding_state.read();
        assert_eq!(state.bindings[&(14, id)].renewal_counter, 1);
        assert_eq!(state.deadlines.heap.len(), 1);
    }

    #[test]
    fn removing_an_incoming_link_reclaims_bindings_and_deadlines_atomically() {
        let router = Router::new(
            node("exit"),
            RouterPolicy::default(),
            Arc::new(Mutex::new(HashMap::new())),
        );
        let removed_id = CircuitId([13; 16]);
        let retained_id = CircuitId([14; 16]);
        install_test_binding(&router, 15, removed_id, Instant::now() + circuit_lease(), 1);
        install_test_binding(
            &router,
            16,
            retained_id,
            Instant::now() + circuit_lease(),
            1,
        );
        router.closed.write().insert((15, CircuitId([15; 16])));

        assert!(router.remove_bindings(15).is_empty());
        let state = router.binding_state.read();
        assert!(!state.bindings.contains_key(&(15, removed_id)));
        assert!(state.bindings.contains_key(&(16, retained_id)));
        assert_eq!(state.deadlines.heap.len(), 1);
        assert_eq!(state.deadlines.heap[0].key.circuit_id, retained_id);
        drop(state);
        assert!(
            router
                .closed
                .read()
                .iter()
                .all(|(incoming, _)| *incoming != 15)
        );
    }

    #[tokio::test]
    async fn exact_lease_expiry_reclaims_only_the_current_generation() {
        backdate_monotonic_epoch();
        let router = Router::new(
            node("exit"),
            RouterPolicy::default(),
            Arc::new(Mutex::new(HashMap::new())),
        );
        let id = CircuitId([10; 16]);
        let now = Instant::now();
        install_test_binding(&router, 12, id, now - Duration::from_secs(1), 3);
        router
            .authorizations()
            .install(12, id, verifying_key("source-key"))
            .await
            .unwrap();

        assert_eq!(router.expire_due_bindings(now).await, vec![(12, id)]);
        assert!(
            !router
                .authorizations()
                .permits(12, id, &verifying_key("source-key"))
                .await
        );
        assert!(
            router
                .renew_binding(12, id, &verifying_key("source-key"), 1)
                .is_err()
        );
    }

    #[tokio::test]
    async fn stale_deadline_generation_cannot_expire_a_renewed_binding() {
        let router = Router::new(
            node("exit"),
            RouterPolicy::default(),
            Arc::new(Mutex::new(HashMap::new())),
        );
        let id = CircuitId([16; 16]);
        let now = Instant::now();
        let renewed_deadline = now + Duration::from_secs(60);
        install_test_binding(&router, 17, id, renewed_deadline, 2);
        {
            let mut state = router.binding_state.write();
            state.deadlines.insert_or_reset(
                LeaseKey {
                    incoming_instance: 17,
                    circuit_id: id,
                },
                now - Duration::from_secs(1),
                1,
            );
        }

        assert!(router.expire_due_bindings(now).await.is_empty());
        let state = router.binding_state.read();
        assert!(state.bindings.contains_key(&(17, id)));
        assert_eq!(state.deadlines.next(), Some(renewed_deadline));
        assert_eq!(state.deadlines.heap[0].generation, 2);
    }

    #[test]
    fn rejects_loop() {
        let o = CircuitOpen {
            source: node("a"),
            destination: node("c"),
            path: vec![node("a"), node("b"), node("b"), node("c")],
        };
        assert_eq!(
            validate_open(&o, &node("b"), &TransitPolicy::default()),
            Err(CircuitError::InvalidPath)
        );
    }

    #[test]
    fn open_validation_does_not_depend_on_packet_mtu() {
        let open = CircuitOpen {
            source: node("a"),
            destination: node("b"),
            path: vec![node("a"), node("b")],
        };
        assert!(validate_open(&open, &node("b"), &TransitPolicy::default()).is_ok());
    }

    #[test]
    fn path_length_is_bounded_by_max_open_path_hops() {
        let path = (0..MAX_OPEN_PATH_HOPS)
            .map(|index| node(&format!("node-{index}")))
            .collect::<Vec<_>>();
        let open = CircuitOpen {
            source: path[0],
            destination: path[MAX_OPEN_PATH_HOPS - 1],
            path,
        };
        assert!(
            validate_open(
                &open,
                &node(&format!("node-{}", MAX_OPEN_PATH_HOPS - 1)),
                &TransitPolicy::default()
            )
            .is_ok()
        );
        let long = (0..=MAX_OPEN_PATH_HOPS + 1)
            .map(|index| node(&format!("node-{index}")))
            .collect::<Vec<_>>();
        let open = CircuitOpen {
            source: long[0],
            destination: long[long.len() - 1],
            path: long,
        };
        assert_eq!(
            validate_open(&open, &node("node-1"), &TransitPolicy::default()),
            Err(CircuitError::InvalidPath)
        );
    }
    #[test]
    fn transit_peer_override_takes_precedence_over_node_default() {
        let open = CircuitOpen {
            source: node("a"),
            destination: node("c"),
            path: vec![node("a"), node("b"), node("c")],
        };
        let policy = TransitPolicy::new(false, HashMap::from([(node("a"), Some(true))]));
        assert!(validate_open(&open, &node("b"), &policy).is_ok());
        let policy = TransitPolicy::new(true, HashMap::from([(node("a"), Some(false))]));
        assert_eq!(
            validate_open(&open, &node("b"), &policy),
            Err(CircuitError::Denied)
        );
    }

    #[test]
    fn unknown_signed_source_can_transit_when_local_default_allows_it() {
        let key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&key.verifying_key());
        let open = CircuitOpen {
            source,
            destination: node("unknown-exit-fingerprint"),
            path: vec![
                source,
                node("relay-fingerprint"),
                node("unknown-exit-fingerprint"),
            ],
        };
        assert!(
            validate_open(&open, &node("relay-fingerprint"), &TransitPolicy::default()).is_ok()
        );
    }
    #[test]
    fn signed_open_covers_identity_circuit_and_ephemeral_key() {
        let key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&key.verifying_key());
        let relay = crate::identity::NodeId::of(&crate::identity::generate().verifying_key());
        let exit = crate::identity::NodeId::of(&crate::identity::generate().verifying_key());
        let request = OpenRequest::new(
            source,
            &key,
            exit,
            vec![source, relay, exit],
            CircuitId([1; 16]),
            [2; 32],
        );
        assert!(request.verify().is_ok());
        let mut tampered = request.clone();
        tampered.destination =
            crate::identity::NodeId::of(&crate::identity::generate().verifying_key());
        assert!(tampered.verify().is_err());
        let mut tampered = request.clone();
        tampered.circuit_id = CircuitId([3; 16]);
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn signed_open_wire_round_trip_and_malformed_inputs_are_rejected() {
        let key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&key.verifying_key());
        let destination = NodeId::from_bytes([0x11; 16]);
        let request = OpenRequest::new(
            source,
            &key,
            destination,
            vec![
                crate::identity::NodeId::of(&key.verifying_key()),
                NodeId::from_bytes([0x11; 16]),
            ],
            CircuitId([4; 16]),
            [5; 32],
        );
        let encoded = request.encode_body();
        assert_eq!(encoded.len(), 1 + 16 + 32 + 32 + 2 + 2 * 16 + 64);
        let decoded = OpenRequest::decode_body(&encoded).unwrap();
        assert_eq!(decoded.source, request.source);
        assert_eq!(decoded.destination, request.destination);
        assert_eq!(decoded.path, request.path);
        assert_eq!(decoded.circuit_id, request.circuit_id);
        assert!(decoded.verify().is_ok());
        let mut bad_domain = encoded.clone();
        bad_domain[0] = 15;
        assert!(OpenRequest::decode_body(&bad_domain).is_err());
        assert!(OpenRequest::decode_body(&encoded[..encoded.len() - 1]).is_err());
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(OpenRequest::decode_body(&trailing).is_err());

        let mut invalid_point = encoded.clone();
        invalid_point[1 + 16 + 32..1 + 16 + 32 + 32].copy_from_slice(&{
            let mut point = [0; 32];
            point[0] = 2;
            point
        });
        assert_eq!(
            OpenRequest::decode_body(&invalid_point).unwrap_err(),
            crate::wire::Error::Invalid("Ed25519 public key")
        );

        let mut bad_signature = request.clone();
        bad_signature.signature = Signature::from_bytes(&[0; 64]);
        assert!(bad_signature.verify().is_err());
        let mut bad_key = request.clone();
        bad_key.public_key = verifying_key("other");
        assert!(bad_key.verify().is_err());
        assert!(request.forwarded().is_ok());
    }

    #[test]
    fn lease_heap_reheaps_after_non_root_removal_and_due_pop() {
        let now = Instant::now();
        let mut deadlines = LeaseDeadlines::default();
        let keys = [
            LeaseKey {
                incoming_instance: 1,
                circuit_id: CircuitId([1; 16]),
            },
            LeaseKey {
                incoming_instance: 2,
                circuit_id: CircuitId([2; 16]),
            },
            LeaseKey {
                incoming_instance: 3,
                circuit_id: CircuitId([3; 16]),
            },
        ];
        deadlines.insert_or_reset(keys[0], now + Duration::from_secs(30), 1);
        deadlines.insert_or_reset(keys[1], now + Duration::from_secs(10), 1);
        deadlines.insert_or_reset(keys[2], now + Duration::from_secs(20), 1);
        assert!(deadlines.remove(keys[2]));
        assert_eq!(deadlines.next(), Some(now + Duration::from_secs(10)));
        assert_eq!(deadlines.pop_due(now + Duration::from_secs(10)).len(), 1);
        assert!(deadlines.remove(keys[0]));
        assert!(!deadlines.remove(keys[0]));
        assert!(deadlines.next().is_none());
    }

    #[test]
    fn manual_path_applies_to_transit_suffixes() {
        let open = CircuitOpen {
            source: node("a"),
            destination: node("c"),
            path: vec![node("a"), node("b"), node("c")],
        };
        let paths = BTreeMap::from([(node("c"), vec![vec![node("b"), node("c")]])]);
        assert!(validate_manual_path(&open, &node("b"), &paths).is_ok());

        let denied = CircuitOpen {
            path: vec![node("a"), node("b"), node("d"), node("c")],
            ..open
        };
        assert_eq!(
            validate_manual_path(&denied, &node("b"), &paths),
            Err(CircuitError::ManualPathDenied)
        );
    }

    #[tokio::test]
    async fn relay_binding_lifecycle_handles_replay_abort_and_link_replacement() {
        backdate_monotonic_epoch();
        let source_key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&source_key.verifying_key());
        let relay_key = crate::identity::generate();
        let relay = crate::identity::NodeId::of(&relay_key.verifying_key());
        let exit_key = crate::identity::generate();
        let exit = crate::identity::NodeId::of(&exit_key.verifying_key());
        let incoming = test_link("source", source, 1);
        let outgoing = test_link("exit", exit, 2);
        let router = Router::new(
            relay,
            RouterPolicy {
                known_sources: HashSet::from([source]),
                ..Default::default()
            },
            TestDirectory {
                links: vec![incoming.clone(), outgoing.clone()],
            },
        );

        let request = OpenRequest::new(
            source,
            &source_key,
            exit,
            vec![source, router.local, exit],
            CircuitId([21; 16]),
            [22; 32],
        );
        let binding = router
            .handle_open(incoming.as_ref(), &request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(binding.outgoing.instance(), 2);
        assert!(
            router
                .handle_open(incoming.as_ref(), &request)
                .await
                .unwrap()
                .is_some()
        );

        let mut rebound = request.clone();
        rebound.ephemeral_public_key = [23; 32];
        rebound.signature = source_key.sign(&rebound.signing_bytes());
        assert!(matches!(
            router.handle_open(incoming.as_ref(), &rebound).await,
            Err(RouterError::Circuit(CircuitError::Rebinding))
        ));

        let incoming_table = router.relay_labels_for(1);
        let outgoing_table = router.relay_labels_for(2);
        incoming_table
            .write()
            .install(request.circuit_id, outgoing.clone())
            .unwrap();
        outgoing_table
            .write()
            .install(request.circuit_id, incoming.clone())
            .unwrap();
        router.remove_relay_labels_for_outgoing(2);
        assert!(incoming_table.read().forward(request.circuit_id).is_none());

        let closed = router
            .close_binding(1, request.circuit_id, &request.public_key, 1)
            .await
            .unwrap();
        assert_eq!(closed.outgoing.unwrap().outgoing.instance(), 2);

        let aborted_id = CircuitId([24; 16]);
        let mut aborted = request.clone();
        aborted.circuit_id = aborted_id;
        aborted.signature = source_key.sign(&aborted.signing_bytes());
        router
            .handle_open(incoming.as_ref(), &aborted)
            .await
            .unwrap();
        assert!(router.abort_relay_binding(1, aborted_id).await.is_some());

        let replaced_id = CircuitId([25; 16]);
        let mut replaced = request.clone();
        replaced.circuit_id = replaced_id;
        replaced.signature = source_key.sign(&replaced.signing_bytes());
        router
            .handle_open(incoming.as_ref(), &replaced)
            .await
            .unwrap();
        assert!(
            router
                .abort_relay_binding_from_outgoing(2, replaced_id)
                .await
                .is_some()
        );

        let removed_id = CircuitId([26; 16]);
        let mut removed = request;
        removed.circuit_id = removed_id;
        removed.signature = source_key.sign(&removed.signing_bytes());
        router
            .handle_open(incoming.as_ref(), &removed)
            .await
            .unwrap();
        assert_eq!(router.remove_bindings(2), vec![(1, removed_id)]);
        router.remove_relay_labels(1);
    }

    #[test]
    fn open_and_manual_path_validation_rejects_all_boundary_forms() {
        let valid = CircuitOpen {
            source: node("a"),
            destination: node("c"),
            path: vec![node("a"), node("b"), node("c")],
        };
        assert_eq!(
            validate_open(
                &CircuitOpen {
                    path: vec![node("a"), node("c")],
                    ..valid.clone()
                },
                &node("missing"),
                &TransitPolicy::default()
            ),
            Err(CircuitError::InvalidPath)
        );
        assert_eq!(
            validate_open(
                &CircuitOpen {
                    source: node("wrong"),
                    ..valid.clone()
                },
                &node("b"),
                &TransitPolicy::default()
            ),
            Err(CircuitError::InvalidPath)
        );
        assert_eq!(
            validate_open(
                &CircuitOpen {
                    path: vec![node("a"), node("b"), node("b"), node("c")],
                    ..valid.clone()
                },
                &node("b"),
                &TransitPolicy::default()
            ),
            Err(CircuitError::InvalidPath)
        );
        assert_eq!(
            validate_open(
                &valid,
                &node("b"),
                &TransitPolicy::new(false, HashMap::new())
            ),
            Err(CircuitError::Denied)
        );
        assert!(validate_manual_path(&valid, &node("b"), &BTreeMap::new()).is_ok());
        assert_eq!(
            validate_manual_path(
                &valid,
                &node("missing"),
                &BTreeMap::from([(node("c"), vec![vec![node("b"), node("c")]])])
            ),
            Err(CircuitError::InvalidPath)
        );
    }

    #[tokio::test]
    async fn circuit_state_handles_missing_refreshes_reverse_lookups_and_label_removal() {
        backdate_monotonic_epoch();
        let router = Router::new(
            node("relay"),
            RouterPolicy::default(),
            TestDirectory { links: Vec::new() },
        );
        let id = CircuitId([31; 16]);
        assert!(!router.refresh_binding(1, id));
        assert!(matches!(
            router.renew_binding(1, id, &verifying_key("source-key"), 1),
            Err(CircuitError::InvalidPath)
        ));
        assert!(router.reverse_relay(2, id).await.is_none());

        let relay = NodeId::from_bytes([0xaa; 16]);
        let exit = NodeId::from_bytes([0xbb; 16]);
        let outgoing = test_link("exit", exit, 2);
        let incoming = test_link("source", node("source"), 1);
        let source_key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&source_key.verifying_key());
        let router = Router::new(
            relay,
            RouterPolicy {
                known_sources: HashSet::from([source]),
                transit: TransitPolicy::new(true, HashMap::from([(node("source"), Some(true))])),
                ..Default::default()
            },
            TestDirectory {
                links: vec![incoming.clone(), outgoing.clone()],
            },
        );
        let request = OpenRequest::new(
            source,
            &source_key,
            exit,
            vec![source, relay, exit],
            id,
            [32; 32],
        );
        let _ = router.handle_open(incoming.as_ref(), &request).await;
        router
            .relay_labels_for(incoming.instance())
            .write()
            .install(id, outgoing.clone())
            .unwrap();
        assert_eq!(
            router
                .reverse_relay(outgoing.instance(), id)
                .await
                .unwrap()
                .instance(),
            incoming.instance()
        );
        router.remove_relay_labels_for_outgoing(outgoing.instance());
        assert!(
            router
                .reverse_relay(outgoing.instance(), id)
                .await
                .is_none()
        );
        assert!(
            router
                .abort_relay_binding_from_outgoing(outgoing.instance(), id)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn exit_open_replay_and_closed_circuit_states_are_rejected() {
        let source_key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&source_key.verifying_key());
        let exit = NodeId::from_bytes([0xcc; 16]);
        let incoming = test_link("source", source, 41);
        let router = Router::new(
            exit,
            RouterPolicy::default(),
            TestDirectory {
                links: vec![incoming.clone()],
            },
        );
        let request = OpenRequest::new(
            source,
            &source_key,
            exit,
            vec![source, exit],
            CircuitId([42; 16]),
            [43; 32],
        );
        assert!(
            router
                .handle_open(incoming.as_ref(), &request)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            router
                .handle_open(incoming.as_ref(), &request)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            router
                .close_binding(
                    incoming.instance(),
                    request.circuit_id,
                    &request.public_key,
                    1
                )
                .await
                .is_some()
        );
        assert!(matches!(
            router.handle_open(incoming.as_ref(), &request).await,
            Err(RouterError::Circuit(CircuitError::Rebinding))
        ));
    }

    #[tokio::test]
    async fn aborted_relay_binding_rejects_immediate_reopen() {
        let relay = NodeId::from_bytes([0xaa; 16]);
        let exit = NodeId::from_bytes([0xbb; 16]);
        let source_key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&source_key.verifying_key());
        let incoming = test_link("source-peer", source, 1);
        let outgoing = test_link("exit-peer", exit, 2);
        let router = Router::new(
            relay,
            RouterPolicy {
                known_sources: HashSet::from([source]),
                ..Default::default()
            },
            TestDirectory {
                links: vec![incoming.clone(), outgoing.clone()],
            },
        );
        let id = CircuitId([77; 16]);
        let request = OpenRequest::new(
            source,
            &source_key,
            exit,
            vec![source, relay, exit],
            id,
            [32; 32],
        );
        assert!(
            router
                .handle_open(incoming.as_ref(), &request)
                .await
                .is_ok()
        );
        assert!(
            router
                .abort_relay_binding(incoming.instance(), id)
                .await
                .is_some()
        );
        assert!(matches!(
            router.handle_open(incoming.as_ref(), &request).await,
            Err(RouterError::Circuit(CircuitError::Rebinding))
        ));
    }

    #[test]
    fn closed_tombstones_are_bounded() {
        let closed = Arc::new(parking_lot::RwLock::new(HashSet::new()));
        for index in 0..(MAX_CLOSED_BINDINGS + 500) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            insert_closed_tombstone(&closed, (1, CircuitId(id)));
        }
        assert!(closed.read().len() <= MAX_CLOSED_BINDINGS);
    }

    #[test]
    fn closed_tombstone_eviction_prefers_the_churning_link() {
        let closed = Arc::new(parking_lot::RwLock::new(HashSet::new()));
        let sheltered = (1, CircuitId([0xaa; 16]));
        insert_closed_tombstone(&closed, sheltered);
        for index in 0..(MAX_CLOSED_BINDINGS + 100) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            insert_closed_tombstone(&closed, (2, CircuitId(id)));
        }
        let guard = closed.read();
        assert!(guard.len() <= MAX_CLOSED_BINDINGS);
        // Churn on link 2 must not evict link 1's tombstone.
        assert!(guard.contains(&sheltered));
    }

    #[test]
    fn overlong_open_paths_are_rejected_at_decode_and_verify() {
        let key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&key.verifying_key());
        let node = |byte: u8| NodeId::from_bytes([byte; 16]);
        let mut path = vec![source];
        path.extend((0..15).map(|index| node(index as u8)));
        path.push(node(0xff));
        assert_eq!(path.len(), MAX_OPEN_PATH_HOPS + 1);
        let request = OpenRequest::new(source, &key, node(0xff), path, CircuitId([1; 16]), [2; 32]);
        assert_eq!(request.verify().unwrap_err(), CircuitError::InvalidPath);
        let body = request.encode_body();
        assert_eq!(
            OpenRequest::decode_body(&body).unwrap_err(),
            crate::wire::Error::Invalid("OPEN path length")
        );
    }

    #[test]
    fn open_paths_are_bounded_everywhere() {
        let long: Vec<NodeId> = (0..(MAX_OPEN_PATH_HOPS + 1))
            .map(|i| node(&format!("n{i}")))
            .collect();
        let open = CircuitOpen {
            source: long[0],
            destination: long[long.len() - 1],
            path: long,
        };
        let transit = TransitPolicy::default();
        assert_eq!(
            validate_open(&open, &open.path[1], &transit).unwrap_err(),
            CircuitError::InvalidPath
        );
    }

    #[test]
    fn lease_heap_sifts_up_after_non_root_removal_and_down_via_right_child() {
        let now = Instant::now();
        let mut deadlines = LeaseDeadlines::default();
        let at = |seconds: u64| now + Duration::from_secs(seconds);
        let keys: Vec<LeaseKey> = (0..6)
            .map(|index| LeaseKey {
                incoming_instance: 1,
                circuit_id: CircuitId([index as u8; 16]),
            })
            .collect();
        for (key, seconds) in keys.iter().zip([10u64, 50, 20, 60, 70, 30]) {
            deadlines.insert_or_reset(*key, at(seconds), 1);
        }
        // Removing the node at index 3 moves the last entry (30) into a slot
        // whose parent (50) is larger, forcing a sift-up.
        assert!(deadlines.remove(keys[3]));
        assert_eq!(deadlines.heap.len(), 5);
        assert_eq!(deadlines.next(), Some(at(10)));
        // Popping the root sifts the new root down through the right child.
        let due = deadlines.pop_due(at(10));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].key, keys[0]);
        assert_eq!(deadlines.next(), Some(at(20)));
    }

    #[test]
    fn verify_rejects_source_identity_mismatch() {
        let key = crate::identity::generate();
        let other = crate::identity::generate();
        let wrong_source = crate::identity::NodeId::of(&other.verifying_key());
        let destination = NodeId::from_bytes([0x11; 16]);
        let request = OpenRequest::new(
            wrong_source,
            &key,
            destination,
            vec![wrong_source, destination],
            CircuitId([6; 16]),
            [7; 32],
        );
        assert!(matches!(request.verify(), Err(CircuitError::Signature(_))));
    }

    #[tokio::test]
    async fn authorization_capacity_is_bounded() {
        let authorizations = CircuitAuthorizations::default();
        for index in 0..MAX_CIRCUIT_AUTHORIZATIONS {
            authorizations
                .install(
                    index as u64,
                    CircuitId([index as u8; 16]),
                    verifying_key("source-key"),
                )
                .await
                .unwrap();
        }
        assert!(matches!(
            authorizations
                .install(
                    MAX_CIRCUIT_AUTHORIZATIONS as u64,
                    CircuitId([255; 16]),
                    verifying_key("source-key"),
                )
                .await,
            Err(CircuitError::Capacity)
        ));
        // Re-installing an existing key does not hit the capacity limit.
        assert!(
            authorizations
                .install(0, CircuitId([0; 16]), verifying_key("source-key"))
                .await
                .is_ok()
        );
    }

    #[test]
    fn label_table_capacity_is_bounded() {
        let mut table = LabelTable::default();
        for index in 0..MAX_LABEL_BINDINGS {
            let link = test_link("peer", node("identity"), index as u64);
            table
                .install(
                    CircuitId([
                        index as u8,
                        (index >> 8) as u8,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ]),
                    link,
                )
                .unwrap();
        }
        assert!(matches!(
            table.install(
                CircuitId([0xff; 16]),
                test_link("peer", node("identity"), 9999)
            ),
            Err(CircuitError::Capacity)
        ));
    }

    #[tokio::test]
    async fn wait_for_lease_change_wakes_on_binding_refresh() {
        let router = Router::new(
            node("exit"),
            RouterPolicy::default(),
            Arc::new(Mutex::new(HashMap::new())),
        );
        backdate_monotonic_epoch();
        let id = CircuitId([22; 16]);
        install_test_binding(&router, 20, id, Instant::now() + circuit_lease(), 1);
        let notify = router.lease_notify.clone();
        let wake = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(2), notify.notified()).await
        });
        // A refresh past the throttle notifies lease waiters.
        let now = monotonic_millis();
        let throttle = lease_refresh_throttle_millis();
        {
            let mut state = router.binding_state.write();
            state
                .bindings
                .get_mut(&(20, id))
                .unwrap()
                .last_refresh_millis
                .store(now.saturating_sub(throttle + 1), Ordering::Relaxed);
        }
        assert!(router.refresh_binding(20, id));
        assert!(wake.await.unwrap().is_ok());
    }

    #[test]
    fn refresh_binding_renews_when_throttle_elapsed_and_rejects_unknown_circuits() {
        backdate_monotonic_epoch();
        let router = Router::new(
            node("exit"),
            RouterPolicy::default(),
            Arc::new(Mutex::new(HashMap::new())),
        );
        let id = CircuitId([17; 16]);
        install_test_binding(&router, 18, id, Instant::now() + circuit_lease(), 1);
        assert!(!router.refresh_binding(18, CircuitId([99; 16])));

        let now = monotonic_millis();
        let throttle = lease_refresh_throttle_millis();
        {
            let mut state = router.binding_state.write();
            state
                .bindings
                .get_mut(&(18, id))
                .unwrap()
                .last_refresh_millis
                .store(now.saturating_sub(throttle + 1), Ordering::Relaxed);
        }
        assert!(router.refresh_binding(18, id));
        let state = router.binding_state.read();
        assert_eq!(state.bindings[&(18, id)].lease_generation, 2);
        assert_eq!(state.deadlines.heap.len(), 1);
    }

    #[test]
    fn renew_binding_extends_the_lease_after_the_throttle() {
        backdate_monotonic_epoch();
        let router = Router::new(
            node("exit"),
            RouterPolicy::default(),
            Arc::new(Mutex::new(HashMap::new())),
        );
        let id = CircuitId([18; 16]);
        install_test_binding(&router, 19, id, Instant::now() + circuit_lease(), 1);
        let now = monotonic_millis();
        let throttle = lease_refresh_throttle_millis();
        {
            let mut state = router.binding_state.write();
            state
                .bindings
                .get_mut(&(19, id))
                .unwrap()
                .last_refresh_millis
                .store(now.saturating_sub(throttle + 1), Ordering::Relaxed);
        }
        router
            .renew_binding(19, id, &verifying_key("source-key"), 1)
            .expect("renewal after throttle extends the lease");
        let state = router.binding_state.read();
        assert_eq!(state.bindings[&(19, id)].lease_generation, 2);
    }

    #[tokio::test]
    async fn expiring_a_relay_binding_cleans_relay_labels_both_ways() {
        let exit = node("exit-identity");
        let incoming = test_link("source", node("source-identity"), 21);
        let outgoing = test_link("exit", exit, 22);
        let router = Router::new(
            node("relay"),
            RouterPolicy::default(),
            TestDirectory {
                links: vec![incoming.clone(), outgoing.clone()],
            },
        );
        let id = CircuitId([19; 16]);
        install_test_binding(&router, 21, id, Instant::now() - Duration::from_secs(1), 1);
        {
            let mut state = router.binding_state.write();
            state.bindings.get_mut(&(21, id)).unwrap().outgoing = Some(outgoing.clone());
        }
        let incoming_table = router.relay_labels_for(21);
        incoming_table
            .write()
            .install(id, outgoing.clone())
            .unwrap();
        let outgoing_table = router.relay_labels_for(22);
        outgoing_table
            .write()
            .install(id, incoming.clone())
            .unwrap();

        assert_eq!(
            router.expire_due_bindings(Instant::now()).await,
            vec![(21, id)]
        );
        assert!(incoming_table.read().forward(id).is_none());
        assert!(outgoing_table.read().forward(id).is_none());
    }

    #[tokio::test]
    async fn reverse_relay_falls_back_to_binding_state_without_labels() {
        let exit = node("exit-identity");
        let incoming = test_link("source", node("source-identity"), 23);
        let outgoing = test_link("exit", exit, 24);
        let router = Router::new(
            node("relay"),
            RouterPolicy::default(),
            TestDirectory {
                links: vec![incoming.clone(), outgoing.clone()],
            },
        );
        let id = CircuitId([20; 16]);
        install_test_binding(&router, 23, id, Instant::now() + circuit_lease(), 1);
        {
            let mut state = router.binding_state.write();
            state.bindings.get_mut(&(23, id)).unwrap().outgoing = Some(outgoing.clone());
        }
        let reversed = router.reverse_relay(24, id).await;
        assert_eq!(reversed.unwrap().instance(), 23);
    }

    #[tokio::test]
    async fn duplicate_relay_circuit_id_cannot_displace_another_sources_reverse_path() {
        let source_a = crate::identity::generate();
        let source_b = crate::identity::generate();
        let relay = crate::identity::NodeId::of(&crate::identity::generate().verifying_key());
        let exit_key = crate::identity::generate();
        let exit = crate::identity::NodeId::of(&exit_key.verifying_key());
        let identity_a = crate::identity::NodeId::of(&source_a.verifying_key());
        let identity_b = crate::identity::NodeId::of(&source_b.verifying_key());
        let source_c = crate::identity::generate();
        let identity_c = crate::identity::NodeId::of(&source_c.verifying_key());
        let first = test_link("source-a", identity_a, 1);
        let second = test_link("source-b", identity_b, 2);
        let third = test_link("source-c", identity_c, 4);
        let outgoing = test_link("exit", exit, 3);
        let router = Router::new(
            relay,
            RouterPolicy {
                known_sources: HashSet::from([identity_a, identity_b, identity_c]),
                ..Default::default()
            },
            TestDirectory {
                links: vec![
                    first.clone(),
                    second.clone(),
                    third.clone(),
                    outgoing.clone(),
                ],
            },
        );
        let id = CircuitId([123; 16]);
        let first_open = OpenRequest::new(
            identity_a,
            &source_a,
            exit,
            vec![identity_a, relay, outgoing.peer_identity()],
            id,
            [11; 32],
        );
        let first_binding = router
            .handle_open(first.as_ref(), &first_open)
            .await
            .unwrap()
            .unwrap();
        router
            .install_relay_open(first.clone(), &first_binding)
            .unwrap();
        let second_open = OpenRequest::new(
            identity_b,
            &source_b,
            outgoing.peer_identity().to_owned(),
            vec![identity_b, relay, outgoing.peer_identity().to_owned()],
            id,
            [12; 32],
        );
        let second_binding = router
            .handle_open(second.as_ref(), &second_open)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            router.install_relay_open(second.clone(), &second_binding),
            Err(CircuitError::Rebinding)
        );
        let table = router.relay_labels_for(outgoing.instance());
        assert_eq!(
            table.read().forward(id).unwrap().outgoing.instance(),
            first.instance()
        );
        let exit_public = exit_key.verifying_key();

        // The losing OPEN's abort must not reclaim the winning source's
        // reverse path just because it shares the outgoing label key.
        router
            .abort_relay_open(second.instance(), id, outgoing.instance())
            .await
            .unwrap();
        assert_eq!(
            table.read().forward(id).unwrap().outgoing.instance(),
            first.instance()
        );
        assert!(
            router
                .binding_state
                .read()
                .bindings
                .contains_key(&(first.instance(), id))
        );
        assert!(
            !router
                .binding_state
                .read()
                .bindings
                .contains_key(&(second.instance(), id))
        );

        let third_open = OpenRequest::new(
            identity_c,
            &source_c,
            outgoing.peer_identity().to_owned(),
            vec![identity_c, relay, outgoing.peer_identity().to_owned()],
            id,
            [13; 32],
        );
        router
            .handle_open(third.as_ref(), &third_open)
            .await
            .unwrap()
            .unwrap();
        let rejected = router
            .abort_relay_reject(outgoing.instance(), id, &exit_public)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rejected.previous.unwrap().instance(), first.instance());
        assert!(
            !router
                .binding_state
                .read()
                .bindings
                .contains_key(&(first.instance(), id))
        );
        assert!(
            router
                .binding_state
                .read()
                .bindings
                .contains_key(&(third.instance(), id))
        );
        assert!(table.read().forward(id).is_none());

        // A stale rejection has no installed owner to act on. The directory
        // entry for a pending OPEN must not substitute for that proof.
        assert!(matches!(
            router
                .abort_relay_reject(outgoing.instance(), id, &exit_public)
                .await,
            Err(CircuitError::Rebinding)
        ));
        assert!(
            router
                .binding_state
                .read()
                .bindings
                .contains_key(&(third.instance(), id))
        );
    }

    #[tokio::test]
    async fn pending_expiry_preserves_an_installed_sources_reverse_label() {
        let source_a = crate::identity::generate();
        let source_b = crate::identity::generate();
        let exit_key = crate::identity::generate();
        let relay = crate::identity::NodeId::of(&crate::identity::generate().verifying_key());
        let identity_a = crate::identity::NodeId::of(&source_a.verifying_key());
        let identity_b = crate::identity::NodeId::of(&source_b.verifying_key());
        let exit = crate::identity::NodeId::of(&exit_key.verifying_key());
        let first = test_link("source-a", identity_a, 41);
        let pending = test_link("source-b", identity_b, 42);
        let outgoing = test_link("exit", exit, 43);
        let router = Router::new(
            relay,
            RouterPolicy {
                known_sources: HashSet::from([identity_a, identity_b]),
                ..Default::default()
            },
            TestDirectory {
                links: vec![first.clone(), pending.clone(), outgoing.clone()],
            },
        );
        let id = CircuitId([124; 16]);
        let first_open = OpenRequest::new(
            identity_a,
            &source_a,
            exit,
            vec![identity_a, relay, outgoing.peer_identity().to_owned()],
            id,
            [201; 32],
        );
        let binding = router
            .handle_open(first.as_ref(), &first_open)
            .await
            .unwrap()
            .unwrap();
        router.install_relay_open(first.clone(), &binding).unwrap();
        let pending_open = OpenRequest::new(
            identity_b,
            &source_b,
            exit,
            vec![identity_b, relay, outgoing.peer_identity().to_owned()],
            id,
            [202; 32],
        );
        router
            .handle_open(pending.as_ref(), &pending_open)
            .await
            .unwrap()
            .unwrap();

        let deadline = Instant::now() - std::time::Duration::from_secs(1);
        let key = LeaseKey {
            incoming_instance: pending.instance(),
            circuit_id: id,
        };
        {
            let mut state = router.binding_state.write();
            let generation = {
                let binding = state.bindings.get_mut(&(pending.instance(), id)).unwrap();
                binding.lease_deadline = deadline;
                binding.lease_generation
            };
            state.deadlines.insert_or_reset(key, deadline, generation);
        }
        assert_eq!(
            router.expire_due_bindings(Instant::now()).await,
            vec![(pending.instance(), id)]
        );

        let labels = router.relay_labels_for(outgoing.instance());
        assert_eq!(
            labels.read().forward(id).unwrap().outgoing.instance(),
            first.instance()
        );
        assert!(
            router
                .binding_state
                .read()
                .bindings
                .contains_key(&(first.instance(), id))
        );
    }

    #[tokio::test]
    async fn relay_reject_accepts_only_authenticated_downstream_signers() {
        let source_key = crate::identity::generate();
        let exit_key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&source_key.verifying_key());
        let exit = crate::identity::NodeId::of(&exit_key.verifying_key());
        let relay = crate::identity::NodeId::of(&crate::identity::generate().verifying_key());
        let incoming = test_link("source", source, 28);
        let outgoing = test_link("exit", exit, 29);
        let router = Router::new(
            relay,
            RouterPolicy {
                known_sources: HashSet::from([source]),
                ..Default::default()
            },
            TestDirectory {
                links: vec![incoming.clone(), outgoing.clone()],
            },
        );
        let request = OpenRequest::new(
            source,
            &source_key,
            exit,
            vec![source, relay, outgoing.peer_identity()],
            CircuitId([23; 16]),
            [24; 32],
        );
        let binding = router
            .handle_open(incoming.as_ref(), &request)
            .await
            .unwrap()
            .unwrap();
        router
            .install_relay_open(incoming.clone(), &binding)
            .unwrap();
        let unrelated = crate::identity::generate();
        let wrong = unrelated.verifying_key();
        assert!(matches!(
            router
                .abort_relay_reject(outgoing.instance(), request.circuit_id, &wrong)
                .await,
            Err(CircuitError::Denied)
        ));
        assert!(
            router
                .binding_state
                .read()
                .bindings
                .contains_key(&(incoming.instance(), request.circuit_id))
        );
        let exit_public = exit_key.verifying_key();
        let rejected = router
            .abort_relay_reject(outgoing.instance(), request.circuit_id, &exit_public)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rejected.previous.unwrap().instance(), incoming.instance());
        assert!(
            !router
                .binding_state
                .read()
                .bindings
                .contains_key(&(incoming.instance(), request.circuit_id))
        );
    }

    #[tokio::test]
    async fn abort_reclaim_late_labels_even_after_link_teardown_removed_binding() {
        let source_key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&source_key.verifying_key());
        let relay = crate::identity::NodeId::of(&crate::identity::generate().verifying_key());
        let exit = crate::identity::NodeId::of(&crate::identity::generate().verifying_key());
        let incoming = test_link("source", source, 26);
        let outgoing = test_link("exit", exit, 27);
        let router = Router::new(
            relay,
            RouterPolicy {
                known_sources: HashSet::from([source]),
                ..Default::default()
            },
            TestDirectory {
                links: vec![incoming.clone(), outgoing.clone()],
            },
        );
        let request = OpenRequest::new(
            source,
            &source_key,
            exit,
            vec![source, relay, exit],
            CircuitId([22; 16]),
            [23; 32],
        );
        let binding = router
            .handle_open(incoming.as_ref(), &request)
            .await
            .unwrap()
            .unwrap();
        let _ = router.remove_link(outgoing.instance());
        // Simulate an OPEN worker that installs labels after teardown already
        // reclaimed the binding. The expected outgoing instance must still be
        // enough for abort to reclaim both late tables.
        let incoming_table = router.relay_labels_for(incoming.instance());
        let outgoing_table = router.relay_labels_for(outgoing.instance());
        incoming_table
            .write()
            .install(request.circuit_id, outgoing.clone())
            .unwrap();
        outgoing_table
            .write()
            .install(request.circuit_id, incoming.clone())
            .unwrap();
        assert!(
            router
                .abort_relay_open(incoming.instance(), request.circuit_id, outgoing.instance())
                .await
                .is_none()
        );
        assert!(incoming_table.read().forward(request.circuit_id).is_none());
        assert!(outgoing_table.read().forward(request.circuit_id).is_none());
        assert_eq!(
            router.install_relay_open(incoming, &binding),
            Err(CircuitError::Rebinding)
        );
    }

    #[tokio::test]
    async fn relay_open_without_permission_or_known_source_is_denied() {
        let source_key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&source_key.verifying_key());
        let relay_key = crate::identity::generate();
        let relay = crate::identity::NodeId::of(&relay_key.verifying_key());
        let exit_key = crate::identity::generate();
        let exit = crate::identity::NodeId::of(&exit_key.verifying_key());
        let incoming = test_link("source", source, 25);
        let router = Router::new(
            relay,
            RouterPolicy::default(),
            TestDirectory {
                links: vec![incoming.clone()],
            },
        );
        let request = OpenRequest::new(
            source,
            &source_key,
            exit,
            vec![source, relay, exit],
            CircuitId([21; 16]),
            [22; 32],
        );
        assert!(matches!(
            router.handle_open(incoming.as_ref(), &request).await,
            Err(RouterError::Circuit(CircuitError::Denied))
        ));
    }

    /// Relay label lookup as the data plane sees it.
    fn next_hop(router: &Router, arrival: u64, circuit_id: CircuitId) -> Option<u64> {
        router
            .relay_labels()
            .read()
            .get(&arrival)
            .and_then(|table| table.read().forward(circuit_id))
            .map(|binding| binding.outgoing.instance())
    }

    async fn permits(
        router: &Router,
        incoming: u64,
        circuit_id: CircuitId,
        key: &SigningKey,
    ) -> bool {
        router
            .authorizations()
            .permits(incoming, circuit_id, &key.verifying_key())
            .await
    }

    async fn release_link(router: &Router, link_instance: u64) -> Vec<(u64, CircuitId)> {
        router.authorizations().remove_link(link_instance).await;
        router.remove_link(link_instance)
    }

    fn open_from(source_key: &SigningKey, path: Vec<NodeId>, circuit_id: CircuitId) -> OpenRequest {
        OpenRequest::new(
            NodeId::of(&source_key.verifying_key()),
            source_key,
            *path.last().unwrap(),
            path,
            circuit_id,
            [circuit_id.0[0]; 32],
        )
    }

    #[tokio::test]
    async fn expiry_and_relay_aborts_tombstone_their_bindings() {
        let relay = NodeId::from_bytes([0xaa; 16]);
        let exit_key = crate::identity::generate();
        let exit = NodeId::of(&exit_key.verifying_key());
        let source_key = crate::identity::generate();
        let source = NodeId::of(&source_key.verifying_key());
        let incoming = test_link("source", source, 1);
        let outgoing = test_link("exit", exit, 2);
        let router = Router::new(
            relay,
            RouterPolicy {
                known_sources: HashSet::from([source]),
                ..Default::default()
            },
            TestDirectory {
                links: vec![incoming.clone(), outgoing.clone()],
            },
        );
        let rebinding = |result: Result<Option<RelayBinding>, RouterError>| {
            matches!(result, Err(RouterError::Circuit(CircuitError::Rebinding)))
        };

        let expiring = open_from(&source_key, vec![source, relay], CircuitId([1; 16]));
        router
            .handle_open(incoming.as_ref(), &expiring)
            .await
            .unwrap();
        let later = Instant::now() + circuit_lease() + Duration::from_secs(1);
        assert_eq!(
            router.expire_due_bindings(later).await,
            vec![(1, expiring.circuit_id)]
        );
        assert!(rebinding(
            router.handle_open(incoming.as_ref(), &expiring).await
        ));

        let aborted = open_from(&source_key, vec![source, relay, exit], CircuitId([2; 16]));
        router
            .handle_open(incoming.as_ref(), &aborted)
            .await
            .unwrap()
            .unwrap();
        assert!(
            router
                .abort_relay_open(1, aborted.circuit_id, 2)
                .await
                .is_some()
        );
        assert!(rebinding(
            router.handle_open(incoming.as_ref(), &aborted).await
        ));

        let rejected = open_from(&source_key, vec![source, relay, exit], CircuitId([3; 16]));
        let binding = router
            .handle_open(incoming.as_ref(), &rejected)
            .await
            .unwrap()
            .unwrap();
        router
            .install_relay_open(incoming.clone(), &binding)
            .unwrap();
        assert!(
            router
                .abort_relay_reject(2, rejected.circuit_id, &exit_key.verifying_key())
                .await
                .unwrap()
                .is_some()
        );
        assert!(rebinding(
            router.handle_open(incoming.as_ref(), &rejected).await
        ));
    }

    #[tokio::test]
    async fn releasing_a_link_reclaims_every_binding_that_touches_it() {
        let relay = NodeId::from_bytes([0xaa; 16]);
        let key_a = crate::identity::generate();
        let key_b = crate::identity::generate();
        let a = NodeId::of(&key_a.verifying_key());
        let b = NodeId::of(&key_b.verifying_key());
        let o = NodeId::from_bytes([0xbb; 16]);
        let link_a = test_link("a", a, 1);
        let link_b = test_link("b", b, 2);
        let link_o = test_link("o", o, 3);
        let router = Router::new(
            relay,
            RouterPolicy {
                known_sources: HashSet::from([a, b]),
                ..Default::default()
            },
            TestDirectory {
                links: vec![link_a.clone(), link_b.clone(), link_o.clone()],
            },
        );
        let (c1, c2, c3, c4, c5) = (
            CircuitId([1; 16]),
            CircuitId([2; 16]),
            CircuitId([3; 16]),
            CircuitId([4; 16]),
            CircuitId([5; 16]),
        );
        // A relays to O, B relays to A, and A also terminates an exit circuit.
        let a_to_o = router
            .handle_open(link_a.as_ref(), &open_from(&key_a, vec![a, relay, o], c1))
            .await
            .unwrap()
            .unwrap();
        router.install_relay_open(link_a.clone(), &a_to_o).unwrap();
        let b_to_a = router
            .handle_open(link_b.as_ref(), &open_from(&key_b, vec![b, relay, a], c2))
            .await
            .unwrap()
            .unwrap();
        router.install_relay_open(link_b.clone(), &b_to_a).unwrap();
        router
            .handle_open(link_a.as_ref(), &open_from(&key_a, vec![a, relay], c3))
            .await
            .unwrap();
        // One closed circuit per incoming Link leaves a tombstone on each.
        let closed_a = open_from(&key_a, vec![a, relay], c4);
        let closed_b = open_from(&key_b, vec![b, relay], c5);
        for (link, request) in [(&link_a, &closed_a), (&link_b, &closed_b)] {
            router.handle_open(link.as_ref(), request).await.unwrap();
            router
                .close_binding(link.instance(), request.circuit_id, &request.public_key, 1)
                .await
                .unwrap();
        }
        assert_eq!(next_hop(&router, 1, c1), Some(3));
        assert_eq!(next_hop(&router, 3, c1), Some(1));
        assert_eq!(next_hop(&router, 2, c2), Some(1));
        assert_eq!(next_hop(&router, 1, c2), Some(2));
        assert!(permits(&router, 1, c3, &key_a).await);

        // Only the binding that arrived elsewhere is reported upstream.
        assert_eq!(release_link(&router, 1).await, vec![(2, c2)]);
        for (incoming, circuit_id) in [(1, c1), (2, c2), (1, c3)] {
            assert!(!router.refresh_binding(incoming, circuit_id));
        }
        assert!(router.next_lease_deadline().is_none());
        for (arrival, circuit_id) in [(1, c1), (3, c1), (2, c2), (1, c2)] {
            assert_eq!(next_hop(&router, arrival, circuit_id), None);
        }
        assert!(!permits(&router, 1, c3, &key_a).await);
        // The released Link's tombstones go with it; other Links keep theirs.
        assert!(router.handle_open(link_a.as_ref(), &closed_a).await.is_ok());
        assert!(matches!(
            router.handle_open(link_b.as_ref(), &closed_b).await,
            Err(RouterError::Circuit(CircuitError::Rebinding))
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "teardown inserts the tombstone after releasing the binding lock"]
    async fn concurrent_reopen_cannot_outrun_an_expiry_tombstone() {
        let exit = NodeId::from_bytes([0xcc; 16]);
        let source_key = crate::identity::generate();
        let source = NodeId::of(&source_key.verifying_key());
        let incoming = test_link("source", source, 1);
        let router = Arc::new(Router::new(
            exit,
            RouterPolicy::default(),
            TestDirectory {
                links: vec![incoming.clone()],
            },
        ));
        let open = |index: u16| {
            let mut id = [0xff; 16];
            id[..2].copy_from_slice(&index.to_be_bytes());
            open_from(&source_key, vec![source, exit], CircuitId(id))
        };
        // Expiry visits deadlines in order, so the target is torn down last,
        // after every filler, which widens any gap between removal and
        // tombstone.
        for index in 0..3000 {
            router
                .handle_open(incoming.as_ref(), &open(index))
                .await
                .unwrap();
        }
        let target = open(u16::MAX);
        router
            .handle_open(incoming.as_ref(), &target)
            .await
            .unwrap();

        let expired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reopen = tokio::spawn({
            let (router, incoming, target, expired) = (
                router.clone(),
                incoming.clone(),
                target.clone(),
                expired.clone(),
            );
            async move {
                while !expired.load(Ordering::Acquire) {
                    let _ = router.handle_open(incoming.as_ref(), &target).await;
                }
            }
        });
        router
            .expire_due_bindings(Instant::now() + circuit_lease() + Duration::from_secs(1))
            .await;
        expired.store(true, Ordering::Release);
        reopen.await.unwrap();

        assert!(matches!(
            router.handle_open(incoming.as_ref(), &target).await,
            Err(RouterError::Circuit(CircuitError::Rebinding))
        ));
    }
}
