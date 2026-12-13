use crate::{
    control::ControlKind,
    identity::NodeId,
    link::{LinkDirectory, LinkDirectoryRef, LinkHandle, LinkRef},
    policy::TransitPolicy,
    wire::{self, Reader, Writer},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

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
    positions: HashMap<BindingKey, usize>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LeaseDeadline {
    at: Instant,
    key: BindingKey,
    generation: u64,
}
impl LeaseDeadlines {
    fn insert_or_reset(&mut self, key: BindingKey, at: Instant, generation: u64) {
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

    fn remove(&mut self, key: BindingKey) -> bool {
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
/// Bound on exit bindings; each one authorizes decrypted egress here.
const MAX_EXIT_BINDINGS: usize = 4096;
/// Bound on relay labels per arrival Link.
const MAX_LABEL_BINDINGS: usize = 4096;
/// Upper bound for teardown tombstones per router. Tombstones are pruned only
/// with their incoming Link, so an unbounded set is a RAM DoS via sequential
/// open/close on one Link.
pub const MAX_CLOSED_BINDINGS: usize = 4096;

/// One circuit hop at this node: the Link its OPEN arrived on and the
/// CircuitId the OPEN carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BindingKey {
    pub incoming: u64,
    pub circuit: CircuitId,
}

impl BindingKey {
    pub fn new(incoming: u64, circuit: CircuitId) -> Self {
        Self { incoming, circuit }
    }
}

struct CircuitBinding {
    source: NodeId,
    destination: NodeId,
    path: Vec<NodeId>,
    public_key: VerifyingKey,
    ephemeral_public_key: [u8; 32],
    /// The next hop of a relay binding; `None` at the exit.
    outgoing: Option<LinkRef>,
    renewal_counter: u64,
    lease_deadline: Instant,
    lease_generation: u64,
    last_refresh_millis: u64,
}

impl CircuitBinding {
    fn new(request: &OpenRequest, outgoing: Option<LinkRef>) -> Self {
        Self {
            source: request.source,
            destination: request.destination,
            path: request.path.clone(),
            public_key: request.public_key,
            ephemeral_public_key: request.ephemeral_public_key,
            outgoing,
            renewal_counter: 0,
            lease_deadline: Instant::now() + circuit_lease(),
            lease_generation: 1,
            last_refresh_millis: 0,
        }
    }

    fn matches(&self, request: &OpenRequest) -> bool {
        self.source == request.source
            && self.destination == request.destination
            && self.path == request.path
            && self.public_key == request.public_key
            && self.ephemeral_public_key == request.ephemeral_public_key
    }

    fn relays_to(&self, outgoing: u64) -> bool {
        self.outgoing
            .as_ref()
            .is_some_and(|link| link.instance() == outgoing)
    }

    fn relay(&self, circuit_id: CircuitId) -> Option<RelayBinding> {
        self.outgoing.clone().map(|outgoing| RelayBinding {
            circuit_id,
            outgoing,
        })
    }

    fn refresh_due(&self, now_millis: u64) -> bool {
        now_millis.saturating_sub(self.last_refresh_millis) >= lease_refresh_throttle_millis()
    }
}

/// Every binding of a Router with the state derived from it: lease
/// deadlines, relay labels, exit authorizations and teardown tombstones.
/// Each transition below runs under the Router's single binding lock, so no
/// reader observes a half-installed or half-removed binding.
#[derive(Default)]
struct BindingTable {
    live: HashMap<BindingKey, CircuitBinding>,
    deadlines: LeaseDeadlines,
    /// Torn-down bindings that a late duplicate OPEN must not resurrect.
    closed: HashSet<BindingKey>,
    /// Installed relay labels by arrival Link. A relay binding owns a forward
    /// label on its incoming Link and a reverse label on its outgoing Link,
    /// each naming the opposite Link as the next hop.
    labels: HashMap<u64, HashMap<CircuitId, LinkRef>>,
    /// Live exit bindings, bounded by `MAX_EXIT_BINDINGS`.
    exits: usize,
}

impl BindingTable {
    fn get(&self, key: BindingKey) -> Option<&CircuitBinding> {
        self.live.get(&key)
    }

    fn bind(&mut self, key: BindingKey, binding: CircuitBinding) -> Result<(), CircuitError> {
        if self.live.contains_key(&key) || self.closed.contains(&key) {
            return Err(CircuitError::Rebinding);
        }
        let exit = binding.outgoing.is_none();
        if exit && self.exits >= MAX_EXIT_BINDINGS {
            return Err(CircuitError::Capacity);
        }
        self.exits += usize::from(exit);
        self.deadlines
            .insert_or_reset(key, binding.lease_deadline, binding.lease_generation);
        self.live.insert(key, binding);
        Ok(())
    }

    /// Publish both labels of the live relay binding `key`.
    fn install_labels(&mut self, key: BindingKey, incoming: LinkRef) -> Result<(), CircuitError> {
        let outgoing = self
            .get(key)
            .and_then(|binding| binding.outgoing.clone())
            .ok_or(CircuitError::Rebinding)?;
        self.check_label(outgoing.instance(), key.circuit, key.incoming)?;
        self.check_label(key.incoming, key.circuit, outgoing.instance())?;
        self.labels
            .entry(outgoing.instance())
            .or_default()
            .insert(key.circuit, incoming);
        self.labels
            .entry(key.incoming)
            .or_default()
            .insert(key.circuit, outgoing);
        Ok(())
    }

    /// A label slot that already names another Link belongs to another
    /// binding and must not be displaced.
    fn check_label(&self, arrival: u64, circuit: CircuitId, next: u64) -> Result<(), CircuitError> {
        let Some(labels) = self.labels.get(&arrival) else {
            return Ok(());
        };
        match labels.get(&circuit) {
            Some(existing) if existing.instance() != next => Err(CircuitError::Rebinding),
            None if labels.len() >= MAX_LABEL_BINDINGS => Err(CircuitError::Capacity),
            _ => Ok(()),
        }
    }

    fn next_hop(&self, arrival: u64, circuit: CircuitId) -> Option<&LinkRef> {
        self.labels.get(&arrival)?.get(&circuit)
    }

    fn remove_label(&mut self, arrival: u64, circuit: CircuitId, next: u64) {
        if let Some(labels) = self.labels.get_mut(&arrival)
            && labels
                .get(&circuit)
                .is_some_and(|label| label.instance() == next)
        {
            labels.remove(&circuit);
            if labels.is_empty() {
                self.labels.remove(&arrival);
            }
        }
    }

    /// Remove a binding with its lease and labels, leaving no tombstone.
    fn unbind(&mut self, key: BindingKey) -> Option<CircuitBinding> {
        let binding = self.live.remove(&key)?;
        self.deadlines.remove(key);
        match &binding.outgoing {
            None => self.exits -= 1,
            Some(outgoing) => {
                self.remove_label(key.incoming, key.circuit, outgoing.instance());
                self.remove_label(outgoing.instance(), key.circuit, key.incoming);
            }
        }
        Some(binding)
    }

    /// Remove a binding and tombstone it in the same critical section, so a
    /// late duplicate OPEN or CLOSE cannot resurrect it.
    fn teardown(&mut self, key: BindingKey) -> Option<CircuitBinding> {
        let binding = self.unbind(key)?;
        self.tombstone(key);
        Some(binding)
    }

    /// At capacity one tombstone is evicted first, preferring the same
    /// incoming Link so a churning Link keeps its pressure off other Links'
    /// tombstones.
    fn tombstone(&mut self, key: BindingKey) {
        if self.closed.len() >= MAX_CLOSED_BINDINGS
            && !self.closed.contains(&key)
            && let Some(victim) = self
                .closed
                .iter()
                .find(|closed| closed.incoming == key.incoming)
                .or_else(|| self.closed.iter().next())
                .copied()
        {
            self.closed.remove(&victim);
        }
        self.closed.insert(key);
    }

    /// Release every binding that arrives on or leaves through `link`, and
    /// the Link's tombstones. Returns the released bindings that arrived on
    /// another Link, whose previous hop must learn the circuit broke.
    fn release_link(&mut self, link: u64) -> Vec<BindingKey> {
        let keys = self
            .live
            .iter()
            .filter(|(key, binding)| key.incoming == link || binding.relays_to(link))
            .map(|(key, _)| *key)
            .collect::<Vec<_>>();
        for key in &keys {
            self.unbind(*key);
        }
        self.closed.retain(|key| key.incoming != link);
        keys.into_iter()
            .filter(|key| key.incoming != link)
            .collect()
    }

    fn expire(&mut self, now: Instant) -> Vec<BindingKey> {
        let mut expired = Vec::new();
        for due in self.deadlines.pop_due(now) {
            let Some(binding) = self.live.get(&due.key) else {
                continue;
            };
            if binding.lease_generation != due.generation || binding.lease_deadline > now {
                let (at, generation) = (binding.lease_deadline, binding.lease_generation);
                self.deadlines.insert_or_reset(due.key, at, generation);
                continue;
            }
            self.teardown(due.key);
            expired.push(due.key);
        }
        expired
    }

    /// Restart the lease unless it already restarted within the refresh
    /// throttle. Returns whether the deadline moved.
    fn extend_lease(&mut self, key: BindingKey, now_millis: u64) -> bool {
        let Some(binding) = self.live.get_mut(&key) else {
            return false;
        };
        if !binding.refresh_due(now_millis) {
            return false;
        }
        binding.last_refresh_millis = now_millis;
        binding.lease_deadline = Instant::now() + circuit_lease();
        binding.lease_generation = binding.lease_generation.saturating_add(1);
        self.deadlines
            .insert_or_reset(key, binding.lease_deadline, binding.lease_generation);
        true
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
    secure_dataplane: bool,
    bindings: parking_lot::RwLock<BindingTable>,
    lease_notify: tokio::sync::Notify,
}
/// Upper bound for OPEN path hops. Wire `count` is a `u16`, but paths are
/// short node lists; bounding decode/verify/validate together prevents a
/// ~4k-hop path from amplifying per-relay clone/forward work.
pub const MAX_OPEN_PATH_HOPS: usize = 16;

#[derive(Clone)]
pub struct RelayBinding {
    pub circuit_id: CircuitId,
    pub outgoing: LinkRef,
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
            secure_dataplane: false,
            bindings: parking_lot::RwLock::new(BindingTable::default()),
            lease_notify: tokio::sync::Notify::new(),
        }
    }

    /// The Link a frame arriving on `arrival` for `circuit_id` is relayed to.
    pub fn next_hop(&self, arrival: u64, circuit_id: CircuitId) -> Option<LinkRef> {
        self.bindings.read().next_hop(arrival, circuit_id).cloned()
    }

    /// Whether `source` opened the exit circuit `key`, which is what entitles
    /// its DATA to leave this node.
    pub fn permits(&self, key: BindingKey, source: &VerifyingKey) -> bool {
        self.bindings
            .read()
            .get(key)
            .is_some_and(|binding| binding.outgoing.is_none() && binding.public_key == *source)
    }

    /// Commit both relay directions only while their exact binding and Links
    /// are still live.
    pub fn install_relay_open(
        &self,
        incoming: LinkRef,
        binding: &RelayBinding,
    ) -> Result<(), CircuitError> {
        let key = BindingKey::new(incoming.instance(), binding.circuit_id);
        let mut bindings = self.bindings.write();
        let current = bindings
            .get(key)
            .and_then(|current| current.outgoing.as_ref());
        if current.is_none_or(|current| {
            current.instance() != binding.outgoing.instance() || current.is_closed()
        }) || incoming.is_closed()
        {
            return Err(CircuitError::Rebinding);
        }
        bindings.install_labels(key, incoming)
    }

    /// Atomically reclaim every binding, label, exit authorization and
    /// tombstone that uses a closing Link. The caller sends best-effort
    /// CircuitBroken feedback for the returned upstream bindings.
    pub fn release_link(&self, link_instance: u64) -> Vec<BindingKey> {
        self.bindings.write().release_link(link_instance)
    }

    /// Abort the relay binding `key` if it still relays to `outgoing`, so a
    /// replacement binding is never removed. This is deliberately separate
    /// from authenticated CLOSE: the source may not have received an ACK
    /// yet, so no source-signed CLOSE exists to authenticate this cleanup.
    /// The tombstone still stops an immediate re-OPEN of the same CircuitId
    /// from resurrecting the relay state the failure just removed.
    pub fn abort_relay(&self, key: BindingKey, outgoing: u64) -> bool {
        let mut bindings = self.bindings.write();
        bindings
            .get(key)
            .is_some_and(|binding| binding.relays_to(outgoing))
            && bindings.teardown(key).is_some()
    }

    /// The relay binding whose next hop for `circuit_id` is `outgoing`,
    /// together with its previous hop.
    pub fn upstream(&self, outgoing: u64, circuit_id: CircuitId) -> Option<(BindingKey, LinkRef)> {
        let key = {
            let bindings = self.bindings.read();
            let relays = |key: &BindingKey| {
                key.circuit == circuit_id
                    && bindings
                        .get(*key)
                        .is_some_and(|binding| binding.relays_to(outgoing))
            };
            bindings
                .next_hop(outgoing, circuit_id)
                .map(|previous| BindingKey::new(previous.instance(), circuit_id))
                .filter(relays)
                .or_else(|| bindings.live.keys().copied().find(relays))?
        };
        Some((key, self.links.by_instance(key.incoming)?))
    }

    /// Authenticate a downstream OPEN rejection and reclaim the relay binding
    /// it rejects before the caller performs any fallible forwarding. Returns
    /// the previous hop to forward the rejection to, or `None` when no relay
    /// binding for `circuit_id` leaves through `outgoing`.
    pub fn abort_relay_reject(
        &self,
        outgoing: u64,
        circuit_id: CircuitId,
        public_key: &VerifyingKey,
    ) -> Result<Option<LinkRef>, CircuitError> {
        let signer = NodeId::of(public_key);
        let mut bindings = self.bindings.write();
        if !bindings
            .live
            .iter()
            .any(|(key, binding)| key.circuit == circuit_id && binding.relays_to(outgoing))
        {
            return Ok(None);
        }
        // The reverse label proves which OPEN has actually been installed.
        // An uninstalled duplicate neither authorizes nor suppresses a
        // rejection for that exact owner, and vice versa.
        let previous = bindings
            .next_hop(outgoing, circuit_id)
            .cloned()
            .ok_or(CircuitError::Rebinding)?;
        let key = BindingKey::new(previous.instance(), circuit_id);
        let binding = bindings
            .get(key)
            .filter(|binding| binding.relays_to(outgoing))
            .ok_or(CircuitError::Rebinding)?;
        let downstream = binding
            .path
            .iter()
            .position(|node| node == &self.local)
            .and_then(|position| binding.path.get(position + 1..));
        if !downstream.is_some_and(|suffix| suffix.contains(&signer)) {
            return Err(CircuitError::Denied);
        }
        bindings.teardown(key);
        Ok(Some(previous))
    }

    /// Refresh after authenticated DATA.  Returns false if the binding has
    /// already been removed.
    ///
    /// Most packets arrive much faster than the lease granularity, so the
    /// per-packet caller only takes the read lock; the write lock and
    /// deadline-heap update run at most once per configured lease refresh
    /// throttle per circuit.
    pub fn refresh_binding(&self, key: BindingKey) -> bool {
        let now = monotonic_millis();
        match self.bindings.read().get(key) {
            None => return false,
            Some(binding) if !binding.refresh_due(now) => return true,
            Some(_) => {}
        }
        let mut bindings = self.bindings.write();
        if bindings.get(key).is_none() {
            return false;
        }
        if bindings.extend_lease(key, now) {
            self.lease_notify.notify_one();
        }
        true
    }
    pub fn next_lease_deadline(&self) -> Option<Instant> {
        self.bindings.read().deadlines.next()
    }
    pub fn expire_due_bindings(&self, now: Instant) -> Vec<BindingKey> {
        self.bindings.write().expire(now)
    }
    pub async fn wait_for_lease_change(&self) {
        self.lease_notify.notified().await;
    }
    /// Remove one established binding and every capability derived from it.
    /// Callers must first authenticate the source-signed lifecycle message.
    pub fn close_binding(
        &self,
        key: BindingKey,
        source_public_key: &VerifyingKey,
        counter: u64,
    ) -> Option<ClosedBinding> {
        let mut bindings = self.bindings.write();
        // Sources number CLOSE from 1; a binding has never seen a CLOSE.
        if counter == 0 || bindings.get(key)?.public_key != *source_public_key {
            return None;
        }
        let binding = bindings.teardown(key)?;
        Some(ClosedBinding {
            outgoing: binding.relay(key.circuit),
        })
    }
    /// Validate and record a strictly monotonic source renewal. The returned
    /// link is the next hop for relays; `None` means this node is the exit.
    pub fn renew_binding(
        &self,
        key: BindingKey,
        source_public_key: &VerifyingKey,
        counter: u64,
    ) -> Result<Option<LinkRef>, CircuitError> {
        let mut bindings = self.bindings.write();
        let binding = bindings
            .live
            .get_mut(&key)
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
        let outgoing = binding.outgoing.clone();
        if counter > binding.renewal_counter {
            binding.renewal_counter = counter;
            if bindings.extend_lease(key, monotonic_millis()) {
                self.lease_notify.notify_one();
            }
        }
        Ok(outgoing)
    }
    pub fn set_secure_dataplane(&mut self, enabled: bool) {
        self.secure_dataplane = enabled;
    }
    pub fn has_secure_dataplane(&self) -> bool {
        self.secure_dataplane
    }
    pub fn handle_open(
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
        let key = BindingKey::new(incoming.instance(), request.circuit_id);
        {
            let bindings = self.bindings.read();
            if let Some(binding) = bindings.get(key) {
                if !binding.matches(request) {
                    return Err(RouterError::Circuit(CircuitError::Rebinding));
                }
                return Ok(binding.relay(key.circuit));
            }
            if bindings.closed.contains(&key) {
                return Err(RouterError::Circuit(CircuitError::Rebinding));
            }
        }
        validate_manual_path(&request.as_open(), &self.local, &self.policy.paths)?;
        let outgoing = if request.destination == self.local {
            None
        } else {
            let next = *request
                .path
                .get(position + 1)
                .ok_or(CircuitError::InvalidPath)?;
            Some(
                self.links
                    .by_peer(next)
                    .ok_or(RouterError::MissingNextHop(next))?,
            )
        };
        let binding = CircuitBinding::new(request, outgoing);
        let relay = binding.relay(key.circuit);
        self.bindings.write().bind(key, binding)?;
        self.lease_notify.notify_one();
        Ok(relay)
    }
}

#[cfg(test)]
impl Router {
    /// Bind an exit circuit for `source` without a signed OPEN.
    pub(crate) fn bind_test_exit(&self, key: BindingKey, source: VerifyingKey) {
        self.bindings
            .write()
            .bind(key, CircuitBinding::for_test(source, None))
            .unwrap();
    }

    /// Bind a relay circuit and install its labels without a signed OPEN.
    pub(crate) fn bind_test_relay(
        &self,
        incoming: LinkRef,
        circuit_id: CircuitId,
        outgoing: LinkRef,
    ) {
        let key = BindingKey::new(incoming.instance(), circuit_id);
        let mut bindings = self.bindings.write();
        bindings
            .bind(
                key,
                CircuitBinding::for_test(
                    crate::test_support::verifying_key("source-key"),
                    Some(outgoing),
                ),
            )
            .unwrap();
        bindings.install_labels(key, incoming).unwrap();
    }
}

#[cfg(test)]
impl CircuitBinding {
    fn for_test(public_key: VerifyingKey, outgoing: Option<LinkRef>) -> Self {
        Self {
            source: crate::test_support::node("source"),
            destination: crate::test_support::node("exit"),
            path: vec![
                crate::test_support::node("source"),
                crate::test_support::node("exit"),
            ],
            public_key,
            ephemeral_public_key: [0; 32],
            outgoing,
            renewal_counter: 0,
            lease_deadline: Instant::now() + circuit_lease(),
            lease_generation: 1,
            last_refresh_millis: 0,
        }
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
        let mut binding = CircuitBinding::for_test(verifying_key("source-key"), None);
        binding.lease_deadline = deadline;
        binding.lease_generation = generation;
        router
            .bindings
            .write()
            .bind(BindingKey::new(incoming_instance, circuit_id), binding)
            .unwrap();
    }

    #[test]
    fn lease_deadlines_reset_in_place_and_remove_cleanly() {
        let now = Instant::now();
        let id = CircuitId([1; 16]);
        let mut deadlines = LeaseDeadlines::default();
        let key = BindingKey::new(7, id);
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

    #[test]
    fn authorization_binds_link_circuit_and_source_and_is_removed_with_link() {
        let router = Router::new(
            node("exit"),
            RouterPolicy::default(),
            Arc::new(Mutex::new(HashMap::new())),
        );
        let id = CircuitId([7; 16]);
        let source = verifying_key("source-key");
        router.bind_test_exit(BindingKey::new(11, id), source);
        assert!(router.permits(BindingKey::new(11, id), &source));
        assert!(!router.permits(BindingKey::new(12, id), &source));
        assert!(!router.permits(BindingKey::new(11, CircuitId([8; 16])), &source));
        assert!(!router.permits(BindingKey::new(11, id), &verifying_key("other-key")));
        router.release_link(11);
        assert!(!router.permits(BindingKey::new(11, id), &source));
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

        assert!(
            router
                .close_binding(BindingKey::new(11, id), &verifying_key("wrong-key"), 1)
                .is_none()
        );
        assert_eq!(router.bindings.read().deadlines.heap.len(), 1);

        let closed = router
            .close_binding(BindingKey::new(11, id), &verifying_key("source-key"), 1)
            .expect("first valid close removes the binding");
        assert!(closed.outgoing.is_none());
        assert!(!router.permits(BindingKey::new(11, id), &verifying_key("source-key")));
        assert!(router.next_lease_deadline().is_none());
        assert!(
            router
                .close_binding(BindingKey::new(11, id), &verifying_key("source-key"), 2)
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
            assert!(router.refresh_binding(BindingKey::new(13, id)));
        }
        assert_eq!(router.bindings.read().deadlines.heap.len(), 1);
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
            router.renew_binding(
                BindingKey::new(14, id),
                &verifying_key("wrong-source-key"),
                1
            ),
            Err(CircuitError::Rebinding)
        ));
        assert!(
            router
                .renew_binding(BindingKey::new(14, id), &verifying_key("source-key"), 1)
                .expect("first authenticated renewal is accepted")
                .is_none()
        );
        assert!(
            router
                .renew_binding(BindingKey::new(14, id), &verifying_key("source-key"), 1)
                .expect("duplicate renewal is idempotent")
                .is_none()
        );
        assert!(matches!(
            router.renew_binding(BindingKey::new(14, id), &verifying_key("source-key"), 0),
            Err(CircuitError::StaleRenewal)
        ));
        let state = router.bindings.read();
        assert_eq!(state.live[&BindingKey::new(14, id)].renewal_counter, 1);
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
        router
            .bindings
            .write()
            .closed
            .insert(BindingKey::new(15, CircuitId([15; 16])));

        assert!(router.release_link(15).is_empty());
        let state = router.bindings.read();
        assert!(!state.live.contains_key(&BindingKey::new(15, removed_id)));
        assert!(state.live.contains_key(&BindingKey::new(16, retained_id)));
        assert_eq!(state.deadlines.heap.len(), 1);
        assert_eq!(state.deadlines.heap[0].key.circuit, retained_id);
        drop(state);
        assert!(
            router
                .bindings
                .read()
                .closed
                .iter()
                .all(|key| key.incoming != 15)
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

        assert_eq!(
            router.expire_due_bindings(now),
            vec![BindingKey::new(12, id)]
        );
        assert!(!router.permits(BindingKey::new(12, id), &verifying_key("source-key")));
        assert!(
            router
                .renew_binding(BindingKey::new(12, id), &verifying_key("source-key"), 1)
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
            let mut state = router.bindings.write();
            state.deadlines.insert_or_reset(
                BindingKey::new(17, id),
                now - Duration::from_secs(1),
                1,
            );
        }

        assert!(router.expire_due_bindings(now).is_empty());
        let state = router.bindings.read();
        assert!(state.live.contains_key(&BindingKey::new(17, id)));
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
            BindingKey::new(1, CircuitId([1; 16])),
            BindingKey::new(2, CircuitId([2; 16])),
            BindingKey::new(3, CircuitId([3; 16])),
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
            .unwrap()
            .unwrap();
        assert_eq!(binding.outgoing.instance(), 2);
        assert!(
            router
                .handle_open(incoming.as_ref(), &request)
                .unwrap()
                .is_some()
        );

        let mut rebound = request.clone();
        rebound.ephemeral_public_key = [23; 32];
        rebound.signature = source_key.sign(&rebound.signing_bytes());
        assert!(matches!(
            router.handle_open(incoming.as_ref(), &rebound),
            Err(RouterError::Circuit(CircuitError::Rebinding))
        ));

        router
            .install_relay_open(incoming.clone(), &binding)
            .unwrap();
        assert_eq!(
            router.next_hop(1, request.circuit_id).unwrap().instance(),
            2
        );
        assert_eq!(
            router.next_hop(2, request.circuit_id).unwrap().instance(),
            1
        );

        let closed = router
            .close_binding(
                BindingKey::new(1, request.circuit_id),
                &request.public_key,
                1,
            )
            .unwrap();
        assert_eq!(closed.outgoing.unwrap().outgoing.instance(), 2);
        assert!(router.next_hop(1, request.circuit_id).is_none());
        assert!(router.next_hop(2, request.circuit_id).is_none());

        let aborted_id = CircuitId([24; 16]);
        let mut aborted = request.clone();
        aborted.circuit_id = aborted_id;
        aborted.signature = source_key.sign(&aborted.signing_bytes());
        router.handle_open(incoming.as_ref(), &aborted).unwrap();
        assert!(router.abort_relay(BindingKey::new(1, aborted_id), 2));

        let replaced_id = CircuitId([25; 16]);
        let mut replaced = request.clone();
        replaced.circuit_id = replaced_id;
        replaced.signature = source_key.sign(&replaced.signing_bytes());
        router.handle_open(incoming.as_ref(), &replaced).unwrap();
        let (key, previous) = router.upstream(2, replaced_id).unwrap();
        assert_eq!(previous.instance(), 1);
        assert!(router.abort_relay(key, 2));

        let removed_id = CircuitId([26; 16]);
        let mut removed = request;
        removed.circuit_id = removed_id;
        removed.signature = source_key.sign(&removed.signing_bytes());
        router.handle_open(incoming.as_ref(), &removed).unwrap();
        assert_eq!(router.release_link(2), vec![BindingKey::new(1, removed_id)]);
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
        assert!(!router.refresh_binding(BindingKey::new(1, id)));
        assert!(matches!(
            router.renew_binding(BindingKey::new(1, id), &verifying_key("source-key"), 1),
            Err(CircuitError::InvalidPath)
        ));
        assert!(router.upstream(2, id).is_none());

        let relay = NodeId::from_bytes([0xaa; 16]);
        let exit = NodeId::from_bytes([0xbb; 16]);
        let source_key = crate::identity::generate();
        let source = crate::identity::NodeId::of(&source_key.verifying_key());
        let outgoing = test_link("exit", exit, 2);
        let incoming = test_link("source", source, 1);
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
            id,
            [32; 32],
        );
        let binding = router
            .handle_open(incoming.as_ref(), &request)
            .unwrap()
            .unwrap();
        router
            .install_relay_open(incoming.clone(), &binding)
            .unwrap();
        let (key, previous) = router.upstream(outgoing.instance(), id).unwrap();
        assert_eq!(key, BindingKey::new(incoming.instance(), id));
        assert_eq!(previous.instance(), incoming.instance());
        router.release_link(outgoing.instance());
        assert!(router.upstream(outgoing.instance(), id).is_none());
        assert!(router.next_hop(incoming.instance(), id).is_none());
        assert!(!router.abort_relay(key, outgoing.instance()));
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
                .unwrap()
                .is_none()
        );
        assert!(
            router
                .handle_open(incoming.as_ref(), &request)
                .unwrap()
                .is_none()
        );
        assert!(
            router
                .close_binding(
                    BindingKey::new(incoming.instance(), request.circuit_id),
                    &request.public_key,
                    1
                )
                .is_some()
        );
        assert!(matches!(
            router.handle_open(incoming.as_ref(), &request),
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
        assert!(router.handle_open(incoming.as_ref(), &request).is_ok());
        assert!(router.abort_relay(
            BindingKey::new(incoming.instance(), id),
            outgoing.instance()
        ));
        assert!(matches!(
            router.handle_open(incoming.as_ref(), &request),
            Err(RouterError::Circuit(CircuitError::Rebinding))
        ));
    }

    #[test]
    fn closed_tombstones_are_bounded() {
        let mut table = BindingTable::default();
        for index in 0..(MAX_CLOSED_BINDINGS + 500) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            table.tombstone(BindingKey::new(1, CircuitId(id)));
        }
        assert!(table.closed.len() <= MAX_CLOSED_BINDINGS);
    }

    #[test]
    fn closed_tombstone_eviction_prefers_the_churning_link() {
        let mut table = BindingTable::default();
        let sheltered = BindingKey::new(1, CircuitId([0xaa; 16]));
        table.tombstone(sheltered);
        for index in 0..(MAX_CLOSED_BINDINGS + 100) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            table.tombstone(BindingKey::new(2, CircuitId(id)));
        }
        assert!(table.closed.len() <= MAX_CLOSED_BINDINGS);
        // Churn on link 2 must not evict link 1's tombstone.
        assert!(table.closed.contains(&sheltered));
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
        let keys: Vec<BindingKey> = (0..6)
            .map(|index| BindingKey::new(1, CircuitId([index as u8; 16])))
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

    #[test]
    fn exit_binding_capacity_is_bounded() {
        let mut table = BindingTable::default();
        let exit = || CircuitBinding::for_test(verifying_key("source-key"), None);
        for index in 0..MAX_EXIT_BINDINGS {
            let key = BindingKey::new(index as u64, CircuitId([index as u8; 16]));
            table.bind(key, exit()).unwrap();
        }
        let extra = BindingKey::new(MAX_EXIT_BINDINGS as u64, CircuitId([255; 16]));
        assert_eq!(table.bind(extra, exit()), Err(CircuitError::Capacity));
        // Relay bindings do not authorize egress and are not counted.
        let relay = CircuitBinding::for_test(
            verifying_key("source-key"),
            Some(test_link("exit", node("exit"), 1)),
        );
        assert!(table.bind(extra, relay).is_ok());
        // Tearing an exit binding down frees its slot.
        table.teardown(BindingKey::new(0, CircuitId([0; 16])));
        let another = BindingKey::new(MAX_EXIT_BINDINGS as u64 + 1, CircuitId([255; 16]));
        assert!(table.bind(another, exit()).is_ok());
    }

    #[test]
    fn relay_label_capacity_is_bounded_per_arrival_link() {
        let mut table = BindingTable::default();
        let incoming = test_link("source", node("source"), 1);
        let install = |table: &mut BindingTable, index: u64| {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&index.to_be_bytes());
            let key = BindingKey::new(incoming.instance(), CircuitId(id));
            let outgoing = test_link("exit", node("exit"), 2 + index);
            table
                .bind(
                    key,
                    CircuitBinding::for_test(verifying_key("source-key"), Some(outgoing)),
                )
                .unwrap();
            table.install_labels(key, incoming.clone())
        };
        for index in 0..MAX_LABEL_BINDINGS as u64 {
            install(&mut table, index).unwrap();
        }
        assert_eq!(
            install(&mut table, MAX_LABEL_BINDINGS as u64),
            Err(CircuitError::Capacity)
        );
    }

    #[tokio::test]
    async fn wait_for_lease_change_wakes_on_binding_refresh() {
        let router = Arc::new(Router::new(
            node("exit"),
            RouterPolicy::default(),
            Arc::new(Mutex::new(HashMap::new())),
        ));
        backdate_monotonic_epoch();
        let id = CircuitId([22; 16]);
        install_test_binding(&router, 20, id, Instant::now() + circuit_lease(), 1);
        let waiter = router.clone();
        let wake = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(2), waiter.wait_for_lease_change()).await
        });
        // A refresh past the throttle notifies lease waiters.
        let now = monotonic_millis();
        let throttle = lease_refresh_throttle_millis();
        {
            let mut state = router.bindings.write();
            state
                .live
                .get_mut(&BindingKey::new(20, id))
                .unwrap()
                .last_refresh_millis = now.saturating_sub(throttle + 1);
        }
        assert!(router.refresh_binding(BindingKey::new(20, id)));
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
        assert!(!router.refresh_binding(BindingKey::new(18, CircuitId([99; 16]))));

        let now = monotonic_millis();
        let throttle = lease_refresh_throttle_millis();
        {
            let mut state = router.bindings.write();
            state
                .live
                .get_mut(&BindingKey::new(18, id))
                .unwrap()
                .last_refresh_millis = now.saturating_sub(throttle + 1);
        }
        assert!(router.refresh_binding(BindingKey::new(18, id)));
        let state = router.bindings.read();
        assert_eq!(state.live[&BindingKey::new(18, id)].lease_generation, 2);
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
            let mut state = router.bindings.write();
            state
                .live
                .get_mut(&BindingKey::new(19, id))
                .unwrap()
                .last_refresh_millis = now.saturating_sub(throttle + 1);
        }
        router
            .renew_binding(BindingKey::new(19, id), &verifying_key("source-key"), 1)
            .expect("renewal after throttle extends the lease");
        let state = router.bindings.read();
        assert_eq!(state.live[&BindingKey::new(19, id)].lease_generation, 2);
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
        router.bind_test_relay(incoming.clone(), id, outgoing.clone());
        assert_eq!(router.next_hop(21, id).unwrap().instance(), 22);
        assert_eq!(router.next_hop(22, id).unwrap().instance(), 21);

        let later = Instant::now() + circuit_lease() + Duration::from_secs(1);
        assert_eq!(
            router.expire_due_bindings(later),
            vec![BindingKey::new(21, id)]
        );
        assert!(router.next_hop(21, id).is_none());
        assert!(router.next_hop(22, id).is_none());
    }

    #[tokio::test]
    async fn upstream_falls_back_to_bindings_without_labels() {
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
        let relay = CircuitBinding::for_test(verifying_key("source-key"), Some(outgoing.clone()));
        router
            .bindings
            .write()
            .bind(BindingKey::new(23, id), relay)
            .unwrap();
        let (key, previous) = router.upstream(24, id).unwrap();
        assert_eq!(key, BindingKey::new(23, id));
        assert_eq!(previous.instance(), 23);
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
            .unwrap()
            .unwrap();
        assert_eq!(
            router.install_relay_open(second.clone(), &second_binding),
            Err(CircuitError::Rebinding)
        );
        assert_eq!(
            router.next_hop(outgoing.instance(), id).unwrap().instance(),
            first.instance()
        );
        let exit_public = exit_key.verifying_key();

        // The losing OPEN's abort must not reclaim the winning source's
        // reverse path just because it shares the outgoing label key.
        assert!(router.abort_relay(BindingKey::new(second.instance(), id), outgoing.instance()));
        assert_eq!(
            router.next_hop(outgoing.instance(), id).unwrap().instance(),
            first.instance()
        );
        assert!(
            router
                .bindings
                .read()
                .live
                .contains_key(&BindingKey::new(first.instance(), id))
        );
        assert!(
            !router
                .bindings
                .read()
                .live
                .contains_key(&BindingKey::new(second.instance(), id))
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
            .unwrap()
            .unwrap();
        let rejected = router
            .abort_relay_reject(outgoing.instance(), id, &exit_public)
            .unwrap()
            .unwrap();
        assert_eq!(rejected.instance(), first.instance());
        assert!(
            !router
                .bindings
                .read()
                .live
                .contains_key(&BindingKey::new(first.instance(), id))
        );
        assert!(
            router
                .bindings
                .read()
                .live
                .contains_key(&BindingKey::new(third.instance(), id))
        );
        assert!(router.next_hop(outgoing.instance(), id).is_none());

        // A stale rejection has no installed owner to act on. The directory
        // entry for a pending OPEN must not substitute for that proof.
        assert!(matches!(
            router.abort_relay_reject(outgoing.instance(), id, &exit_public),
            Err(CircuitError::Rebinding)
        ));
        assert!(
            router
                .bindings
                .read()
                .live
                .contains_key(&BindingKey::new(third.instance(), id))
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
            .unwrap()
            .unwrap();

        let deadline = Instant::now() - std::time::Duration::from_secs(1);
        let key = BindingKey::new(pending.instance(), id);
        {
            let mut state = router.bindings.write();
            let generation = {
                let binding = state
                    .live
                    .get_mut(&BindingKey::new(pending.instance(), id))
                    .unwrap();
                binding.lease_deadline = deadline;
                binding.lease_generation
            };
            state.deadlines.insert_or_reset(key, deadline, generation);
        }
        assert_eq!(
            router.expire_due_bindings(Instant::now()),
            vec![BindingKey::new(pending.instance(), id)]
        );

        assert_eq!(
            router.next_hop(outgoing.instance(), id).unwrap().instance(),
            first.instance()
        );
        assert!(
            router
                .bindings
                .read()
                .live
                .contains_key(&BindingKey::new(first.instance(), id))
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
            .unwrap()
            .unwrap();
        router
            .install_relay_open(incoming.clone(), &binding)
            .unwrap();
        let unrelated = crate::identity::generate();
        let wrong = unrelated.verifying_key();
        assert!(matches!(
            router.abort_relay_reject(outgoing.instance(), request.circuit_id, &wrong),
            Err(CircuitError::Denied)
        ));
        assert!(
            router
                .bindings
                .read()
                .live
                .contains_key(&BindingKey::new(incoming.instance(), request.circuit_id))
        );
        let exit_public = exit_key.verifying_key();
        let rejected = router
            .abort_relay_reject(outgoing.instance(), request.circuit_id, &exit_public)
            .unwrap()
            .unwrap();
        assert_eq!(rejected.instance(), incoming.instance());
        assert!(
            !router
                .bindings
                .read()
                .live
                .contains_key(&BindingKey::new(incoming.instance(), request.circuit_id))
        );
    }

    #[tokio::test]
    async fn late_relay_install_after_link_teardown_is_refused() {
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
            .unwrap()
            .unwrap();
        let _ = router.release_link(outgoing.instance());
        // An OPEN worker that finishes forwarding after teardown reclaimed
        // its binding cannot publish labels for it, so nothing is left for
        // its abort to reclaim.
        assert_eq!(
            router.install_relay_open(incoming.clone(), &binding),
            Err(CircuitError::Rebinding)
        );
        assert!(
            router
                .next_hop(incoming.instance(), request.circuit_id)
                .is_none()
        );
        assert!(
            router
                .next_hop(outgoing.instance(), request.circuit_id)
                .is_none()
        );
        assert!(!router.abort_relay(
            BindingKey::new(incoming.instance(), request.circuit_id),
            outgoing.instance()
        ));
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
            router.handle_open(incoming.as_ref(), &request),
            Err(RouterError::Circuit(CircuitError::Denied))
        ));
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
        router.handle_open(incoming.as_ref(), &expiring).unwrap();
        let later = Instant::now() + circuit_lease() + Duration::from_secs(1);
        assert_eq!(
            router.expire_due_bindings(later),
            vec![BindingKey::new(1, expiring.circuit_id)]
        );
        assert!(rebinding(router.handle_open(incoming.as_ref(), &expiring)));

        let aborted = open_from(&source_key, vec![source, relay, exit], CircuitId([2; 16]));
        router
            .handle_open(incoming.as_ref(), &aborted)
            .unwrap()
            .unwrap();
        assert!(router.abort_relay(BindingKey::new(1, aborted.circuit_id), 2));
        assert!(rebinding(router.handle_open(incoming.as_ref(), &aborted)));

        let rejected = open_from(&source_key, vec![source, relay, exit], CircuitId([3; 16]));
        let binding = router
            .handle_open(incoming.as_ref(), &rejected)
            .unwrap()
            .unwrap();
        router
            .install_relay_open(incoming.clone(), &binding)
            .unwrap();
        assert!(
            router
                .abort_relay_reject(2, rejected.circuit_id, &exit_key.verifying_key())
                .unwrap()
                .is_some()
        );
        assert!(rebinding(router.handle_open(incoming.as_ref(), &rejected)));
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
            .unwrap()
            .unwrap();
        router.install_relay_open(link_a.clone(), &a_to_o).unwrap();
        let b_to_a = router
            .handle_open(link_b.as_ref(), &open_from(&key_b, vec![b, relay, a], c2))
            .unwrap()
            .unwrap();
        router.install_relay_open(link_b.clone(), &b_to_a).unwrap();
        router
            .handle_open(link_a.as_ref(), &open_from(&key_a, vec![a, relay], c3))
            .unwrap();
        // One closed circuit per incoming Link leaves a tombstone on each.
        let closed_a = open_from(&key_a, vec![a, relay], c4);
        let closed_b = open_from(&key_b, vec![b, relay], c5);
        for (link, request) in [(&link_a, &closed_a), (&link_b, &closed_b)] {
            router.handle_open(link.as_ref(), request).unwrap();
            router
                .close_binding(
                    BindingKey::new(link.instance(), request.circuit_id),
                    &request.public_key,
                    1,
                )
                .unwrap();
        }
        assert_eq!(router.next_hop(1, c1).map(|link| link.instance()), Some(3));
        assert_eq!(router.next_hop(3, c1).map(|link| link.instance()), Some(1));
        assert_eq!(router.next_hop(2, c2).map(|link| link.instance()), Some(1));
        assert_eq!(router.next_hop(1, c2).map(|link| link.instance()), Some(2));
        assert!(router.permits(BindingKey::new(1, c3), &key_a.verifying_key()));

        // Only the binding that arrived elsewhere is reported upstream.
        assert_eq!(router.release_link(1), vec![BindingKey::new(2, c2)]);
        for (incoming, circuit_id) in [(1, c1), (2, c2), (1, c3)] {
            assert!(!router.refresh_binding(BindingKey::new(incoming, circuit_id)));
        }
        assert!(router.next_lease_deadline().is_none());
        for (arrival, circuit_id) in [(1, c1), (3, c1), (2, c2), (1, c2)] {
            assert_eq!(
                router
                    .next_hop(arrival, circuit_id)
                    .map(|link| link.instance()),
                None
            );
        }
        assert!(!router.permits(BindingKey::new(1, c3), &key_a.verifying_key()));
        // The released Link's tombstones go with it; other Links keep theirs.
        assert!(router.handle_open(link_a.as_ref(), &closed_a).is_ok());
        assert!(matches!(
            router.handle_open(link_b.as_ref(), &closed_b),
            Err(RouterError::Circuit(CircuitError::Rebinding))
        ));
    }

    #[test]
    fn concurrent_reopen_cannot_outrun_an_expiry_tombstone() {
        let exit = NodeId::from_bytes([0xcc; 16]);
        let source_key = crate::identity::generate();
        let source = NodeId::of(&source_key.verifying_key());
        let incoming = test_link("source", source, 1);
        let router = Router::new(
            exit,
            RouterPolicy::default(),
            TestDirectory {
                links: vec![incoming.clone()],
            },
        );
        let open = |index: u16| {
            let mut id = [0xff; 16];
            id[..2].copy_from_slice(&index.to_be_bytes());
            open_from(&source_key, vec![source, exit], CircuitId(id))
        };
        // Expiry visits deadlines in order, so the target is torn down last,
        // after every filler, which widens any gap between removal and
        // tombstone.
        for index in 0..3000 {
            router.handle_open(incoming.as_ref(), &open(index)).unwrap();
        }
        let target = open(u16::MAX);
        router.handle_open(incoming.as_ref(), &target).unwrap();

        let expired = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !expired.load(std::sync::atomic::Ordering::Acquire) {
                    let _ = router.handle_open(incoming.as_ref(), &target);
                }
            });
            router.expire_due_bindings(Instant::now() + circuit_lease() + Duration::from_secs(1));
            expired.store(true, std::sync::atomic::Ordering::Release);
        });

        assert!(matches!(
            router.handle_open(incoming.as_ref(), &target),
            Err(RouterError::Circuit(CircuitError::Rebinding))
        ));
    }
}
