//! Stateful return-path demultiplexing for overlapping source address spaces.
//!
//! The final circuit node still knows which authenticated circuit delivered a
//! plaintext packet.  This table preserves that fact across the kernel/TUN
//! boundary.  TCP/UDP source ports and ICMP Echo identifiers are rewritten
//! only when their reverse tuple would otherwise collide.

use crate::{
    circuit::CircuitId,
    link::LinkRef,
    packet::{AH, Direction, IpView, TransportIds},
};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

fn return_flow_ttl() -> Duration {
    crate::timing::active().return_flow_ttl
}
const MAX_RETURN_FLOWS: usize = 65_536;
/// Expired flows are swept at most once per interval; lookups in between
/// treat an expired flow as already gone.
const PRUNE_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone)]
pub struct ReturnTarget {
    pub link: LinkRef,
    pub circuit_id: CircuitId,
}

#[derive(Clone)]
pub struct ReturnTranslation {
    pub target: ReturnTarget,
    pub fake_destination: Option<IpAddr>,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct FlowTuple {
    remote: IpAddr,
    local: IpAddr,
    protocol: u8,
    remote_id: u16,
    local_id: u16,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct ForwardTuple {
    source: IpAddr,
    destination: IpAddr,
    protocol: u8,
    source_id: u16,
    destination_id: u16,
    link_instance: u64,
    circuit_id: CircuitId,
}

struct Flow {
    forward: ForwardTuple,
    original_local_id: u16,
    fake_destination: Option<IpAddr>,
    target: ReturnTarget,
    expires: Instant,
}

#[derive(Default)]
struct State {
    reverse: HashMap<FlowTuple, Flow>,
    forward: HashMap<ForwardTuple, FlowTuple>,
    next_id: u16,
    next_prune: Option<Instant>,
    keys: HashMap<(u64, CircuitId), chacha20poly1305::Key>,
    senders: HashMap<(u64, CircuitId), crate::crypto::SenderSession>,
    dns_senders: HashMap<(u64, CircuitId), crate::crypto::SenderSession>,
}

#[derive(Clone, Default)]
pub struct ReturnFlowTable {
    state: Arc<Mutex<State>>,
    active: Arc<AtomicBool>,
}

impl ReturnFlowTable {
    pub fn install_circuit(
        &self,
        link_instance: u64,
        circuit_id: CircuitId,
        key: chacha20poly1305::Key,
    ) {
        let mut state = self.state.lock();
        state.keys.entry((link_instance, circuit_id)).or_insert(key);
    }

    pub fn encrypt_dns_return(
        &self,
        link_instance: u64,
        circuit_id: CircuitId,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let mut state = self.state.lock();
        let key = *state.keys.get(&(link_instance, circuit_id))?;
        state
            .dns_senders
            .entry((link_instance, circuit_id))
            .or_insert_with(|| crate::crypto::SenderSession::dns_return_from_key(circuit_id, key))
            .encrypt(payload)
            .ok()
            .map(ToOwned::to_owned)
    }

    pub fn encrypt_return(&self, target: &ReturnTarget, packet: &[u8]) -> Option<Vec<u8>> {
        let mut state = self.state.lock();
        let lookup = (target.link.instance(), target.circuit_id);
        let key = *state.keys.get(&lookup)?;
        state
            .senders
            .entry(lookup)
            .or_insert_with(|| {
                crate::crypto::SenderSession::return_from_key(target.circuit_id, key)
            })
            .encrypt(packet)
            .ok()
            .map(ToOwned::to_owned)
    }

    /// Register a packet immediately before the final node writes it to TUN.
    ///
    /// `Ok(true)` means a reliable reverse association was installed.
    /// `Ok(false)` is a protocol for which only best-effort tuple association
    /// is possible.  A supported transport that cannot allocate state returns
    /// `Err`, so callers can fail closed rather than emit an ambiguous flow.
    pub fn track_forward(
        &self,
        packet: &mut [u8],
        fake_destination: Option<IpAddr>,
        link: LinkRef,
        circuit_id: CircuitId,
    ) -> Result<bool, &'static str> {
        let view = IpView::parse(packet).ok_or("malformed IP packet")?;
        let transport = view.transport.ok_or("malformed IP packet")?;
        if transport.protocol == AH || transport.authenticated {
            return Err("AH cannot be return-path translated");
        }
        let ids = transport
            .ids(packet, Direction::Forward)
            .ok_or("supported transport header is unavailable")?;
        let forward = ForwardTuple {
            source: view.source,
            destination: view.destination,
            protocol: ids.protocol,
            source_id: ids.local,
            destination_id: ids.remote,
            link_instance: link.instance(),
            circuit_id,
        };
        let now = Instant::now();
        let mut state = self.state.lock();
        state.prune_if_due(now);
        if let Some(reverse_key) = state.forward.get(&forward).copied() {
            match state.reverse.get_mut(&reverse_key) {
                Some(flow) if flow.expires > now => {
                    flow.expires = now + return_flow_ttl();
                    if flow.fake_destination != fake_destination {
                        return Err("FakeIP metadata changed for an existing return flow");
                    }
                    if reverse_key.local_id != ids.local {
                        ids.rewrite(packet, reverse_key.local_id);
                    }
                    return Ok(ids.is_rewritable());
                }
                _ => state.remove(&reverse_key),
            }
        }
        if state.reverse.len() >= MAX_RETURN_FLOWS {
            state.prune(now);
            if state.reverse.len() >= MAX_RETURN_FLOWS {
                return Err("return-flow capacity exhausted");
            }
        }
        let base = FlowTuple {
            remote: view.destination,
            local: view.source,
            protocol: ids.protocol,
            remote_id: ids.remote,
            local_id: ids.local,
        };
        let State {
            reverse, next_id, ..
        } = &mut *state;
        let live = |key: &FlowTuple| reverse.get(key).is_some_and(|flow| flow.expires > now);
        let translated = if !live(&base) {
            ids.local
        } else if ids.is_rewritable() {
            allocate_id(next_id, base, |candidate| live(&candidate))
                .ok_or("transport identifier space exhausted")?
        } else {
            return Err("ambiguous protocol without a rewritable identifier");
        };
        let reverse_key = FlowTuple {
            local_id: translated,
            ..base
        };
        // An expired flow still holding the identifier gives way.
        state.remove(&reverse_key);
        if translated != ids.local {
            ids.rewrite(packet, translated);
        }
        state.forward.insert(forward.clone(), reverse_key);
        state.reverse.insert(
            reverse_key,
            Flow {
                forward,
                original_local_id: ids.local,
                fake_destination,
                target: ReturnTarget { link, circuit_id },
                expires: now + return_flow_ttl(),
            },
        );
        self.active.store(true, Ordering::Release);
        Ok(ids.is_rewritable())
    }

    /// Match and restore a kernel return packet before ordinary route lookup.
    pub fn translate_return(&self, packet: &mut [u8]) -> Option<ReturnTranslation> {
        if !self.active.load(Ordering::Acquire) {
            return None;
        }
        let view = IpView::parse(packet)?;
        // Only rewritable transports are return-translated; opaque protocols
        // fall back to ordinary route lookup.
        let ids = view
            .transport?
            .ids(packet, Direction::Return)
            .filter(TransportIds::is_rewritable)?;
        let key = FlowTuple {
            remote: view.source,
            local: view.destination,
            protocol: ids.protocol,
            remote_id: ids.remote,
            local_id: ids.local,
        };
        let now = Instant::now();
        let mut state = self.state.lock();
        state.prune_if_due(now);
        if state.reverse.is_empty() {
            self.active.store(false, Ordering::Release);
            return None;
        }
        let flow = state
            .reverse
            .get_mut(&key)
            .filter(|flow| flow.expires > now)?;
        flow.expires = now + return_flow_ttl();
        let original = flow.original_local_id;
        let target = flow.target.clone();
        let fake_destination = flow.fake_destination;
        if original != ids.local {
            ids.rewrite(packet, original);
        }
        Some(ReturnTranslation {
            target,
            fake_destination,
        })
    }

    pub fn remove_link(&self, link_instance: u64) {
        let mut state = self.state.lock();
        state
            .reverse
            .retain(|_, flow| flow.forward.link_instance != link_instance);
        let State {
            reverse, forward, ..
        } = &mut *state;
        forward.retain(|_, key| reverse.contains_key(key));
        state
            .senders
            .retain(|(instance, _), _| *instance != link_instance);
        state
            .dns_senders
            .retain(|(instance, _), _| *instance != link_instance);
        state
            .keys
            .retain(|(instance, _), _| *instance != link_instance);
        self.active
            .store(!state.reverse.is_empty(), Ordering::Release);
    }

    pub fn remove_circuit(&self, link_instance: u64, circuit_id: CircuitId) {
        let mut state = self.state.lock();
        state.reverse.retain(|_, flow| {
            flow.forward.link_instance != link_instance || flow.forward.circuit_id != circuit_id
        });
        let State {
            reverse, forward, ..
        } = &mut *state;
        forward.retain(|_, key| reverse.contains_key(key));
        state.senders.remove(&(link_instance, circuit_id));
        state.dns_senders.remove(&(link_instance, circuit_id));
        state.keys.remove(&(link_instance, circuit_id));
        self.active
            .store(!state.reverse.is_empty(), Ordering::Release);
    }
}

fn allocate_id(
    next_id: &mut u16,
    template: FlowTuple,
    occupied: impl Fn(FlowTuple) -> bool,
) -> Option<u16> {
    for _ in 0..u16::MAX {
        *next_id = next_id.wrapping_add(1).max(1);
        let candidate = FlowTuple {
            local_id: *next_id,
            ..template
        };
        if !occupied(candidate) {
            return Some(*next_id);
        }
    }
    None
}

impl State {
    /// Sweeps expired flows, at most once per `PRUNE_INTERVAL`.
    fn prune_if_due(&mut self, now: Instant) {
        if self.next_prune.is_none_or(|due| now >= due) {
            self.prune(now);
        }
    }

    fn prune(&mut self, now: Instant) {
        self.reverse.retain(|_, flow| flow.expires > now);
        let reverse = &self.reverse;
        self.forward.retain(|_, key| reverse.contains_key(key));
        self.next_prune = Some(now + PRUNE_INTERVAL);
    }

    fn remove(&mut self, key: &FlowTuple) {
        if let Some(flow) = self.reverse.remove(key) {
            self.forward.remove(&flow.forward);
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::Link;

    async fn connected_full_quic_links() -> (Arc<Link>, Arc<Link>) {
        let pair = crate::test_support::LinkPairSpec {
            protocol: crate::config::CarrierProtocol::QuicFull,
            ..Default::default()
        }
        .connect()
        .await;
        (pair.client_link, pair.server_link)
    }

    fn read_u16(packet: &[u8], offset: usize) -> Option<u16> {
        Some(u16::from_be_bytes([
            *packet.get(offset)?,
            *packet.get(offset + 1)?,
        ]))
    }

    fn udp(
        source: [u8; 4],
        destination: [u8; 4],
        source_port: u16,
        destination_port: u16,
    ) -> Vec<u8> {
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet[20..22].copy_from_slice(&source_port.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet
    }

    #[test]
    fn colliding_circuits_allocate_a_distinct_return_identifier() {
        let template = FlowTuple {
            remote: "192.0.2.1".parse().unwrap(),
            local: "198.18.0.1".parse().unwrap(),
            protocol: 17,
            remote_id: 53,
            local_id: 40_000,
        };
        let occupied = std::collections::HashSet::from([template]);
        let mut next = 39_999;
        let allocated = allocate_id(&mut next, template, |key| occupied.contains(&key)).unwrap();
        assert_ne!(allocated, template.local_id);
    }

    #[test]
    fn return_cipher_is_created_lazily_from_installed_circuit_key() {
        let table = ReturnFlowTable::default();
        let circuit_id = CircuitId([7; 16]);
        let key = chacha20poly1305::Key::from([9; 32]);
        table.install_circuit(11, circuit_id, key);
        assert!(table.state.lock().dns_senders.is_empty());
        let frame = table
            .encrypt_dns_return(11, circuit_id, b"response")
            .unwrap();
        assert_eq!(table.state.lock().dns_senders.len(), 1);
        let source = crate::identity::generate();
        let mut receiver = crate::crypto::ReceiverSessions::default();
        receiver.install_return(circuit_id, source.verifying_key(), key);
        let (_, direction, _, payload) = receiver.open_data(&frame).unwrap();
        assert_eq!(direction, crate::crypto::DataDirection::DnsReturn);
        assert_eq!(payload, b"response");
    }

    #[test]
    fn removing_a_link_drops_return_flow_cipher_state() {
        let table = ReturnFlowTable::default();
        let circuit_id = CircuitId([8; 16]);
        let key = chacha20poly1305::Key::from([10; 32]);
        table.install_circuit(12, circuit_id, key);
        assert!(
            table
                .encrypt_dns_return(12, circuit_id, b"response")
                .is_some()
        );
        {
            let mut state = table.state.lock();
            state.senders.insert(
                (12, circuit_id),
                crate::crypto::SenderSession::return_from_key(circuit_id, key),
            );
            assert_eq!(state.keys.len(), 1);
            assert_eq!(state.senders.len(), 1);
            assert_eq!(state.dns_senders.len(), 1);
        }

        table.remove_link(12);

        let state = table.state.lock();
        assert!(state.keys.is_empty());
        assert!(state.senders.is_empty());
        assert!(state.dns_senders.is_empty());
        assert!(!table.active.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn tracks_collisions_restores_returns_and_reclaims_circuit_state() {
        let (link, _peer) = connected_full_quic_links().await;
        let table = ReturnFlowTable::default();
        let circuit_id = CircuitId([31; 16]);
        let fake_destination = Some("198.18.0.10".parse().unwrap());

        let mut first = udp([10, 0, 0, 1], [192, 0, 2, 1], 40_000, 53);
        assert!(
            table
                .track_forward(&mut first, fake_destination, link.clone(), circuit_id,)
                .unwrap()
        );
        assert_eq!(read_u16(&first, 20), Some(40_000));

        let mut collision = udp([10, 0, 0, 1], [192, 0, 2, 1], 40_000, 53);
        let second_circuit = CircuitId([32; 16]);
        assert!(
            table
                .track_forward(
                    &mut collision,
                    fake_destination,
                    link.clone(),
                    second_circuit,
                )
                .unwrap()
        );
        let translated_port = read_u16(&collision, 20).unwrap();
        assert_ne!(translated_port, 40_000);

        let mut returned = udp([192, 0, 2, 1], [10, 0, 0, 1], 53, translated_port);
        let translation = table.translate_return(&mut returned).unwrap();
        assert_eq!(translation.target.circuit_id, second_circuit);
        assert_eq!(translation.fake_destination, fake_destination);
        assert_eq!(read_u16(&returned, 22), Some(40_000));

        assert!(
            table
                .track_forward(&mut first, fake_destination, link.clone(), circuit_id,)
                .unwrap()
        );
        assert!(
            table
                .track_forward(
                    &mut first,
                    Some("198.18.0.11".parse().unwrap()),
                    link.clone(),
                    circuit_id,
                )
                .is_err()
        );

        table.install_circuit(1, circuit_id, chacha20poly1305::Key::from([41; 32]));
        assert!(
            table
                .encrypt_return(
                    &ReturnTarget {
                        link: link.clone(),
                        circuit_id,
                    },
                    &first
                )
                .is_none()
        );
        table.install_circuit(
            link.instance(),
            circuit_id,
            chacha20poly1305::Key::from([41; 32]),
        );
        assert!(
            table
                .encrypt_return(
                    &ReturnTarget {
                        link: link.clone(),
                        circuit_id,
                    },
                    &first,
                )
                .is_some()
        );

        table.remove_circuit(link.instance(), second_circuit);
        let mut removed_return = udp([192, 0, 2, 1], [10, 0, 0, 1], 53, translated_port);
        assert!(table.translate_return(&mut removed_return).is_none());
        table.remove_link(link.instance());
        assert!(table.translate_return(&mut first).is_none());
    }

    #[tokio::test]
    async fn rejects_ambiguous_and_unsupported_transports_and_refreshes_duplicate_flows() {
        let (link, _peer) = connected_full_quic_links().await;
        let table = ReturnFlowTable::default();
        let circuit_id = CircuitId([42; 16]);

        let mut ah = udp([10, 0, 0, 1], [192, 0, 2, 1], 1, 2);
        ah[9] = 51;
        assert_eq!(
            table.track_forward(&mut ah, None, link.clone(), circuit_id),
            Err("AH cannot be return-path translated")
        );

        let mut malformed_udp = udp([10, 0, 0, 1], [192, 0, 2, 1], 1, 2);
        malformed_udp.truncate(25);
        assert_eq!(
            table.track_forward(&mut malformed_udp, None, link.clone(), circuit_id),
            Err("supported transport header is unavailable")
        );

        let mut opaque = udp([10, 0, 0, 1], [192, 0, 2, 1], 1, 2);
        opaque[9] = 47;
        assert_eq!(
            table.track_forward(&mut opaque, None, link.clone(), circuit_id),
            Ok(false)
        );

        let mut duplicate = udp([10, 0, 0, 1], [192, 0, 2, 1], 1, 2);
        assert!(
            table
                .track_forward(&mut duplicate, None, link.clone(), circuit_id)
                .unwrap()
        );
        // A collision with the same forward tuple is refreshed in place.
        assert!(
            table
                .track_forward(&mut duplicate, None, link.clone(), circuit_id)
                .unwrap()
        );
        let mut changed = duplicate.clone();
        assert_eq!(
            table.track_forward(
                &mut changed,
                Some("198.18.0.2".parse().unwrap()),
                link,
                circuit_id,
            ),
            Err("FakeIP metadata changed for an existing return flow")
        );
    }

    #[test]
    fn tuple_allocation_reports_exhaustion_without_reusing_an_occupied_id() {
        let template = FlowTuple {
            remote: "192.0.2.1".parse().unwrap(),
            local: "198.18.0.1".parse().unwrap(),
            protocol: 17,
            remote_id: 53,
            local_id: 1,
        };
        let mut next = 0;
        assert_eq!(allocate_id(&mut next, template, |_| true), None);
    }

    /// Fills the table to capacity with flows expiring at `expires`.
    fn fill(table: &ReturnFlowTable, link: &LinkRef, circuit_id: CircuitId, expires: Instant) {
        let mut state = table.state.lock();
        for index in 0..MAX_RETURN_FLOWS {
            state.reverse.insert(
                FlowTuple {
                    remote: "192.0.2.1".parse().unwrap(),
                    local: "198.18.0.1".parse().unwrap(),
                    protocol: 17,
                    remote_id: 1,
                    local_id: index as u16,
                },
                Flow {
                    forward: ForwardTuple {
                        source: "10.0.0.1".parse().unwrap(),
                        destination: "198.18.0.1".parse().unwrap(),
                        protocol: 17,
                        source_id: index as u16,
                        destination_id: 1,
                        link_instance: link.instance(),
                        circuit_id,
                    },
                    original_local_id: index as u16,
                    fake_destination: None,
                    target: ReturnTarget {
                        link: link.clone(),
                        circuit_id,
                    },
                    expires,
                },
            );
        }
    }

    #[tokio::test]
    async fn return_flow_capacity_is_bounded() {
        let (link, _peer) = connected_full_quic_links().await;
        let link: LinkRef = link;
        let table = ReturnFlowTable::default();
        let circuit_id = CircuitId([43; 16]);
        fill(
            &table,
            &link,
            circuit_id,
            Instant::now() + Duration::from_secs(60),
        );
        let mut packet = udp([10, 0, 0, 1], [198, 18, 0, 1], 40_001, 53);
        assert_eq!(
            table.track_forward(&mut packet, None, link, circuit_id),
            Err("return-flow capacity exhausted")
        );
    }

    #[tokio::test]
    async fn ambiguous_opaque_flow_is_rejected_on_second_collision() {
        let (link, _peer) = connected_full_quic_links().await;
        let table = ReturnFlowTable::default();
        let first_circuit = CircuitId([44; 16]);
        let second_circuit = CircuitId([45; 16]);
        let mut opaque = udp([10, 0, 0, 1], [192, 0, 2, 1], 1, 2);
        opaque[9] = 47;
        assert_eq!(
            table.track_forward(&mut opaque, None, link.clone(), first_circuit),
            Ok(false)
        );
        // A different circuit reuses the same flow tuple: the base key is
        // already in the reverse table and the protocol has no rewritable
        // identifier, so the collision cannot be disambiguated.
        assert_eq!(
            table.track_forward(&mut opaque, None, link, second_circuit),
            Err("ambiguous protocol without a rewritable identifier")
        );
    }

    #[tokio::test]
    async fn colliding_echo_identifiers_round_trip_and_opaque_returns_are_untranslated() {
        let (link, _peer) = connected_full_quic_links().await;
        let table = ReturnFlowTable::default();
        let echo = |source: [u8; 4], destination: [u8; 4], kind: u8| {
            let mut packet = udp(source, destination, 0, 0);
            packet[9] = 1;
            packet[20..28].copy_from_slice(&[kind, 0, 0, 0, 0, 77, 0, 1]);
            packet
        };
        let mut first = echo([10, 0, 0, 1], [192, 0, 2, 1], 8);
        let mut second = first.clone();
        assert_eq!(
            table.track_forward(&mut first, None, link.clone(), CircuitId([46; 16])),
            Ok(true)
        );
        let second_circuit = CircuitId([47; 16]);
        assert_eq!(
            table.track_forward(&mut second, None, link.clone(), second_circuit),
            Ok(true)
        );
        let translated = read_u16(&second, 24).unwrap();
        assert_ne!(translated, 77);

        let mut reply = echo([192, 0, 2, 1], [10, 0, 0, 1], 0);
        reply[24..26].copy_from_slice(&translated.to_be_bytes());
        let translation = table.translate_return(&mut reply).unwrap();
        assert_eq!(translation.target.circuit_id, second_circuit);
        assert_eq!(read_u16(&reply, 24), Some(77));

        // Opaque protocols are tracked best-effort but never return-translated.
        let mut opaque = udp([10, 0, 0, 1], [192, 0, 2, 1], 1, 2);
        opaque[9] = 47;
        assert_eq!(
            table.track_forward(&mut opaque, None, link, second_circuit),
            Ok(false)
        );
        let mut opaque_reply = udp([192, 0, 2, 1], [10, 0, 0, 1], 2, 1);
        opaque_reply[9] = 47;
        assert!(table.translate_return(&mut opaque_reply).is_none());
    }

    #[test]
    fn translate_return_on_empty_table_is_none() {
        let table = ReturnFlowTable::default();
        let mut packet = udp([192, 0, 2, 1], [10, 0, 0, 1], 53, 40_000);
        assert!(table.translate_return(&mut packet).is_none());
    }

    /// Ages every tracked flow to its expiry without waiting a TTL.
    fn expire_all(table: &ReturnFlowTable) {
        let now = Instant::now();
        for flow in table.state.lock().reverse.values_mut() {
            flow.expires = now;
        }
    }

    #[tokio::test]
    async fn expired_return_flows_are_no_longer_translated() {
        let (link, _peer) = connected_full_quic_links().await;
        let table = ReturnFlowTable::default();
        let circuit_id = CircuitId([48; 16]);
        let mut request = udp([10, 0, 0, 1], [192, 0, 2, 1], 40_000, 53);
        assert_eq!(
            table.track_forward(&mut request, None, link, circuit_id),
            Ok(true)
        );
        let mut reply = udp([192, 0, 2, 1], [10, 0, 0, 1], 53, 40_000);
        assert!(table.translate_return(&mut reply.clone()).is_some());

        expire_all(&table);
        assert!(table.translate_return(&mut reply).is_none());
    }

    #[tokio::test]
    async fn expired_return_flows_release_their_identifiers_and_capacity() {
        let (link, _peer) = connected_full_quic_links().await;
        let table = ReturnFlowTable::default();
        let first_circuit = CircuitId([49; 16]);
        let second_circuit = CircuitId([50; 16]);
        let request = udp([10, 0, 0, 1], [192, 0, 2, 1], 40_000, 53);
        assert_eq!(
            table.track_forward(&mut request.clone(), None, link.clone(), first_circuit),
            Ok(true)
        );
        let mut collision = request.clone();
        assert_eq!(
            table.track_forward(&mut collision, None, link.clone(), second_circuit),
            Ok(true)
        );
        assert_ne!(read_u16(&collision, 20), Some(40_000));

        // Once both flows expire, the second circuit's flow is tracked anew
        // under its own identifier instead of refreshing its translation.
        expire_all(&table);
        let mut renewed = request.clone();
        assert_eq!(
            table.track_forward(&mut renewed, None, link.clone(), second_circuit),
            Ok(true)
        );
        assert_eq!(renewed, request);
        let mut reply = udp([192, 0, 2, 1], [10, 0, 0, 1], 53, 40_000);
        let translation = table.translate_return(&mut reply).unwrap();
        assert_eq!(translation.target.circuit_id, second_circuit);

        // Expired flows do not count against the table capacity.
        let link: LinkRef = link;
        fill(&table, &link, first_circuit, Instant::now());
        let mut packet = udp([10, 0, 0, 3], [192, 0, 2, 1], 1, 53);
        assert_eq!(
            table.track_forward(&mut packet, None, link, first_circuit),
            Ok(true)
        );
    }

    #[tokio::test]
    async fn expired_flows_are_swept_once_per_interval() {
        let (link, _peer) = connected_full_quic_links().await;
        let table = ReturnFlowTable::default();
        let mut request = udp([10, 0, 0, 1], [192, 0, 2, 1], 40_000, 53);
        assert_eq!(
            table.track_forward(&mut request, None, link, CircuitId([51; 16])),
            Ok(true)
        );
        expire_all(&table);
        let swept = |table: &ReturnFlowTable| {
            let state = table.state.lock();
            state.reverse.is_empty() && state.forward.is_empty()
        };
        let mut unrelated = udp([192, 0, 2, 9], [10, 0, 0, 9], 53, 40_000);

        table.state.lock().next_prune = Some(Instant::now() + Duration::from_secs(3600));
        assert!(table.translate_return(&mut unrelated).is_none());
        assert!(!swept(&table));
        assert!(table.active.load(Ordering::Acquire));

        table.state.lock().next_prune = Some(Instant::now());
        assert!(table.translate_return(&mut unrelated).is_none());
        assert!(swept(&table));
        assert!(!table.active.load(Ordering::Acquire));
    }
}
