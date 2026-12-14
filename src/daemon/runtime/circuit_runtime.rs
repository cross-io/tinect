//! Runtime-owned assembly facade for the independent Circuit managers.

use super::LinkRegistry;
use crate::{
    carrier::Link,
    circuit::{
        BindingKey, CircuitId, Router,
        lease::{CircuitOpenManager, SessionManager},
    },
    identity::NodeId,
    link::{LinkDirectory, LinkRef},
    return_path::ReturnFlowTable,
};

/// Groups Circuit dependencies for composition without merging their locks or
/// hot paths into one manager or state machine.
#[derive(Clone, Default)]
pub struct CircuitRuntime {
    pub sessions: SessionManager,
    pub opens: CircuitOpenManager,
    pub return_flows: ReturnFlowTable,
    pub circuit_dns: crate::dataplane::CircuitDnsClient,
}

impl CircuitRuntime {
    /// Reclaim every circuit resource tied to a closing Link. Router state
    /// goes first, so no frame is authorized or relayed for the Link while
    /// the rest is reclaimed. Returns the released relay bindings whose
    /// previous hop must learn the circuit broke.
    pub fn release_link(&self, router: &Router, link: &Link) -> Vec<BindingKey> {
        let broken = router.release_link(link.instance());
        self.sessions.remove_link(link.instance());
        self.return_flows.remove_link(link.instance());
        self.circuit_dns.remove_link(link.instance());
        self.opens
            .remove_link(link.instance(), link.lifecycle_token());
        broken
    }

    /// Reclaim the data-plane state of one circuit on `link_instance`: the
    /// incoming Link of a torn-down binding, or the first hop of a source
    /// circuit.
    pub fn release_circuit(&self, link_instance: u64, circuit_id: CircuitId) {
        self.sessions.remove_circuit(link_instance, circuit_id);
        self.return_flows.remove_circuit(link_instance, circuit_id);
        self.circuit_dns.remove_circuit(link_instance, circuit_id);
    }
}

impl LinkDirectory for LinkRegistry {
    fn by_peer(&self, peer_identity: NodeId) -> Option<LinkRef> {
        self.lock()
            .values()
            .find(|link| link.peer_identity == peer_identity)
            .cloned()
            .map(|link| link as LinkRef)
    }

    fn by_instance(&self, instance: u64) -> Option<LinkRef> {
        self.lock()
            .values()
            .find(|link| link.instance() == instance)
            .cloned()
            .map(|link| link as LinkRef)
    }
}
