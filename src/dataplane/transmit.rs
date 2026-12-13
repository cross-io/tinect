//! The TUN transmit path.

use super::*;
use std::collections::hash_map::Entry;

const MAX_DIRECT_FALLBACK_FLOWS: usize = 65_536;

/// Direct-fallback flows in insertion order, so a full table evicts the
/// oldest flow in O(log N), not via an O(N) scan or a hash-random victim an
/// attacker could churn.
#[derive(Default)]
pub(super) struct DirectFlows {
    sequences: HashMap<ConntrackFlowKey, u64>,
    order: BTreeMap<u64, ConntrackFlowKey>,
    last_sequence: u64,
}

impl DirectFlows {
    pub(super) fn contains(&self, flow: &ConntrackFlowKey) -> bool {
        self.sequences.contains_key(flow)
    }

    /// The oldest flow, when the table is full and `flow` is not yet tracked.
    pub(super) fn eviction_candidate(&self, flow: &ConntrackFlowKey) -> Option<&ConntrackFlowKey> {
        if self.contains(flow) || self.sequences.len() < MAX_DIRECT_FALLBACK_FLOWS {
            return None;
        }
        self.order.values().next()
    }

    /// Starts tracking `flow`. Repeat packets keep their sequence: minting a
    /// fresh one would orphan order entries and let eviction delete a live
    /// flow's conntrack entry from under it.
    pub(super) fn insert(&mut self, flow: ConntrackFlowKey) {
        if let Entry::Vacant(entry) = self.sequences.entry(flow) {
            self.last_sequence = self.last_sequence.wrapping_add(1).max(1);
            self.order.insert(self.last_sequence, entry.key().clone());
            entry.insert(self.last_sequence);
        }
    }

    pub(super) fn remove(&mut self, flow: &ConntrackFlowKey) {
        if let Some(sequence) = self.sequences.remove(flow) {
            self.order.remove(&sequence);
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn flow(index: u32) -> ConntrackFlowKey {
        let mut packet = vec![0_u8; 28];
        packet[0] = 0x45;
        packet[9] = crate::packet::UDP;
        packet[12..16].copy_from_slice(&[10, 64, 0, 1]);
        packet[16..20].copy_from_slice(&[198, 51, (index >> 16) as u8, 7]);
        packet[20..22].copy_from_slice(&(index as u16).to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        ConntrackFlowKey::parse(&packet).unwrap()
    }

    #[test]
    fn direct_flows_evict_in_insertion_order_once_full() {
        let capacity = MAX_DIRECT_FALLBACK_FLOWS as u32;
        let mut flows = DirectFlows::default();
        for index in 0..capacity {
            assert!(flows.eviction_candidate(&flow(index)).is_none());
            flows.insert(flow(index));
        }
        // A tracked flow never needs room, and a repeat packet keeps its
        // original position.
        flows.insert(flow(0));
        assert!(flows.eviction_candidate(&flow(0)).is_none());
        assert_eq!(flows.eviction_candidate(&flow(capacity)), Some(&flow(0)));

        flows.remove(&flow(0));
        assert!(!flows.contains(&flow(0)));
        assert!(flows.eviction_candidate(&flow(capacity)).is_none());
        flows.insert(flow(capacity));
        assert_eq!(flows.eviction_candidate(&flow(0)), Some(&flow(1)));
    }
}
