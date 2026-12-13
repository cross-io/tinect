//! The authenticated Link handshake: the signed Hello and its acknowledgement.

use super::{CarrierError, read_bytes, write_bytes};
use crate::{
    config::Peer,
    identity::{self, NodeId, encode_public},
    physical::PhysicalSession,
    priority::{self, PriorityClass},
    wire::{Reader, Writer},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use parking_lot::Mutex;
use quinn::Connection;
use std::{
    collections::{BTreeMap, HashSet},
    net::SocketAddr,
    sync::OnceLock,
};

pub const CAP_RELIABLE_TOPOLOGY_STREAM: u32 = 1;

/// What a completed handshake establishes for one Link.
pub(super) struct Handshake {
    /// The peer key proven by the handshake signature.
    pub(super) peer_key: VerifyingKey,
    pub(super) peer_identity: NodeId,
    pub(super) physical: PhysicalSession,
    /// The id the peer puts on bare frames addressed to this Link.
    pub(super) local_receive_id: ReceiveId,
    /// The id this Link puts on bare frames addressed to the peer.
    pub(super) remote_receive_id: u32,
    /// The negotiated FEC repair rate; zero disables FEC.
    pub(super) repair_rate: u16,
    /// The connection's RFC-0017 gate. The identity exchange is its first S0
    /// writer, and the same admission domain then serves the Link.
    pub(super) priority: priority::Gate,
}

/// Initiator side: send a signed Hello with a fresh nonce and verify that
/// the acknowledgement comes from `peer_key`.
pub(super) async fn initiate(
    connection: &Connection,
    local_key: &SigningKey,
    peer_key: &VerifyingKey,
    repair_rate: u16,
) -> Result<Handshake, CarrierError> {
    let priority = priority::Gate::default();
    if !priority.admit_stream(PriorityClass::S0, 0).await {
        return Err(CarrierError::AdmissionRejected);
    }
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|e| CarrierError::Protocol(e.to_string()))?;
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).expect("OS random source unavailable");
    let local_receive_id = ReceiveId::allocate();
    let hello = HandshakeFrame::sign(
        local_key,
        &nonce,
        local_receive_id.get(),
        CAP_RELIABLE_TOPOLOGY_STREAM,
        (repair_rate != 0).then_some(repair_rate.min(crate::fec::MAX_RATE_MILLI)),
    );
    write_bytes(&mut send, &hello.encode_hello(&nonce)?).await?;
    let ack = HandshakeFrame::decode_ack(&read_bytes(&mut recv, usize::from(u16::MAX)).await?)?;
    ack.verify_from(peer_key, &nonce)?;
    require_reliable_topology(ack.capabilities)?;
    Ok(Handshake {
        peer_key: *peer_key,
        peer_identity: ack.identity,
        physical: physical_session(local_key, peer_key, &nonce)?,
        local_receive_id,
        remote_receive_id: ack.receive_id,
        repair_rate: negotiated_repair_rate(repair_rate, ack.repair_rate),
        priority,
    })
}

/// Responder side: authenticate the Hello as one of `peers` and answer it.
/// Returns the configured name of the authenticated peer.
pub(super) async fn respond(
    connection: &Connection,
    peers: &BTreeMap<String, Peer>,
    accept_connections: bool,
    local_key: &SigningKey,
    repair_rate: u16,
) -> Result<(String, Handshake), CarrierError> {
    let remote = connection.remote_address();
    let priority = priority::Gate::default();
    let (mut send, mut recv) = connection
        .accept_bi()
        .await
        .map_err(inbound_failure(remote, "opening identity stream"))?;
    let (hello, nonce) =
        HandshakeFrame::decode_hello(&read_bytes(&mut recv, usize::from(u16::MAX)).await?)
            .map_err(inbound_failure(remote, "reading identity hello"))?;
    let public_key = encode_public(&hello.public_key);
    let Some((peer_name, peer)) = peers.iter().find(|(_, peer)| peer.public_key == public_key)
    else {
        return Err(CarrierError::Identity(
            "unknown peer cannot establish a link".into(),
        ));
    };
    if !peer.accepts_connections(accept_connections) {
        return Err(CarrierError::Identity(
            "peer is not allowed to connect".into(),
        ));
    }
    if hello.identity != NodeId::of(&hello.public_key) {
        return Err(CarrierError::Identity(
            "peer identity does not match public key".into(),
        ));
    }
    hello.verify(&nonce)?;
    require_reliable_topology(hello.capabilities)?;
    let local_receive_id = ReceiveId::allocate();
    let ack = HandshakeFrame::sign(
        local_key,
        &nonce,
        local_receive_id.get(),
        CAP_RELIABLE_TOPOLOGY_STREAM,
        (repair_rate != 0 && hello.repair_rate.is_some_and(|rate| rate != 0))
            .then_some(repair_rate.min(crate::fec::MAX_RATE_MILLI)),
    );
    if !priority.admit_stream(PriorityClass::S0, 0).await {
        return Err(CarrierError::AdmissionRejected);
    }
    write_bytes(&mut send, &ack.encode_ack()?)
        .await
        .map_err(inbound_failure(remote, "sending identity acknowledgement"))?;
    Ok((
        peer_name.clone(),
        Handshake {
            peer_key: hello.public_key,
            peer_identity: hello.identity,
            physical: physical_session(local_key, &hello.public_key, &nonce)?,
            local_receive_id,
            remote_receive_id: hello.receive_id,
            repair_rate: negotiated_repair_rate(repair_rate, hello.repair_rate),
            priority,
        },
    ))
}

fn inbound_failure<E: std::fmt::Display>(
    remote: SocketAddr,
    stage: &'static str,
) -> impl FnOnce(E) -> CarrierError {
    move |error| CarrierError::InboundHandshake {
        remote,
        stage,
        reason: error.to_string(),
    }
}

fn require_reliable_topology(capabilities: u32) -> Result<(), CarrierError> {
    if capabilities & CAP_RELIABLE_TOPOLOGY_STREAM == 0 {
        return Err(CarrierError::Protocol(
            "peer does not support reliable topology stream".into(),
        ));
    }
    Ok(())
}

fn physical_session(
    local_key: &SigningKey,
    peer_key: &VerifyingKey,
    nonce: &[u8; 32],
) -> Result<PhysicalSession, CarrierError> {
    PhysicalSession::new(local_key, peer_key, nonce)
        .map_err(|e| CarrierError::Protocol(e.to_string()))
}

/// FEC runs only when both sides offer it, at the lower of the two rates.
fn negotiated_repair_rate(local: u16, peer: Option<u16>) -> u16 {
    local.min(peer.unwrap_or(0)).min(crate::fec::MAX_RATE_MILLI)
}

/// A process-unique, non-zero bare receive id. Dropping it releases the id,
/// so a failed handshake cannot leak one.
#[derive(Debug)]
pub(super) struct ReceiveId(u32);

impl ReceiveId {
    fn allocate() -> Self {
        Self(receive_id_allocator().allocate().unwrap_or(1))
    }

    pub(super) fn get(&self) -> u32 {
        self.0
    }
}

impl Drop for ReceiveId {
    fn drop(&mut self) {
        receive_id_allocator().release(self.0);
    }
}

fn receive_id_allocator() -> parking_lot::MutexGuard<'static, ReceiveIdAllocator> {
    static ALLOCATOR: OnceLock<Mutex<ReceiveIdAllocator>> = OnceLock::new();
    ALLOCATOR.get_or_init(Default::default).lock()
}

#[derive(Default)]
struct ReceiveIdAllocator {
    active: HashSet<u32>,
    next: u32,
}

impl ReceiveIdAllocator {
    fn allocate(&mut self) -> Option<u32> {
        for _ in 0..u32::MAX {
            self.next = self.next.wrapping_add(1).max(1);
            if self.active.insert(self.next) {
                return Some(self.next);
            }
        }
        None
    }

    fn release(&mut self, id: u32) {
        self.active.remove(&id);
    }
}

/// The two Link handshake frames. The initiator's Hello carries a fresh
/// nonce; the acceptor's acknowledgement omits it from the wire but still
/// signs it.
#[derive(Clone, Copy)]
pub(super) enum HandshakeKind {
    Hello = 1,
    Ack = 2,
}

impl HandshakeKind {
    /// Only a Hello carries the nonce on the wire.
    pub(super) fn carrying<T>(nonce: &Option<T>) -> Self {
        if nonce.is_some() {
            Self::Hello
        } else {
            Self::Ack
        }
    }

    pub(super) fn unexpected(self) -> &'static str {
        match self {
            Self::Hello => "expected hello",
            Self::Ack => "expected hello acknowledgement",
        }
    }

    pub(super) fn invalid_extension(self) -> &'static str {
        match self {
            Self::Hello => "invalid hello FEC extension",
            Self::Ack => "invalid acknowledgement FEC extension",
        }
    }
}

/// An authenticated Link handshake frame. Hello and acknowledgement carry the
/// same fields and both sign
/// `identity | public key | Hello nonce | receive id | capabilities | [repair rate]`.
#[derive(Debug, Clone)]
pub(super) struct HandshakeFrame {
    pub(super) identity: NodeId,
    pub(super) public_key: VerifyingKey,
    pub(super) receive_id: u32,
    pub(super) capabilities: u32,
    pub(super) repair_rate: Option<u16>,
    pub(super) signature: Signature,
}

impl HandshakeFrame {
    pub(super) fn sign(
        key: &SigningKey,
        nonce: &[u8; 32],
        receive_id: u32,
        capabilities: u32,
        repair_rate: Option<u16>,
    ) -> Self {
        let public_key = key.verifying_key();
        let mut frame = Self {
            identity: NodeId::of(&public_key),
            public_key,
            receive_id,
            capabilities,
            repair_rate,
            signature: Signature::from_bytes(&[0; 64]),
        };
        frame.signature = key.sign(&frame.transcript(nonce));
        frame
    }

    /// Checks the signature over the Hello nonce this frame answers or carries.
    pub(super) fn verify(&self, nonce: &[u8; 32]) -> Result<(), CarrierError> {
        identity::verify(&self.public_key, &self.transcript(nonce), &self.signature)
            .map_err(|e| CarrierError::Identity(e.to_string()))
    }

    /// Additionally requires the frame to come from `expected`.
    pub(super) fn verify_from(
        &self,
        expected: &VerifyingKey,
        nonce: &[u8; 32],
    ) -> Result<(), CarrierError> {
        if self.public_key != *expected || self.identity != NodeId::of(expected) {
            return Err(CarrierError::Identity("unexpected peer identity".into()));
        }
        self.verify(nonce)
    }

    pub(super) fn transcript(&self, nonce: &[u8; 32]) -> Vec<u8> {
        let mut out = Writer::new();
        self.write_fields(&mut out, Some(nonce));
        out.finish()
    }

    pub(super) fn write_fields(&self, out: &mut Writer, nonce: Option<&[u8; 32]>) {
        out.raw(self.identity.as_bytes());
        out.raw(self.public_key.as_bytes());
        if let Some(nonce) = nonce {
            out.raw(nonce);
        }
        out.u32(self.receive_id);
        out.u32(self.capabilities);
        if let Some(rate) = self.repair_rate {
            out.u16(rate);
        }
    }

    pub(super) fn encode_hello(&self, nonce: &[u8; 32]) -> Result<Vec<u8>, CarrierError> {
        self.encode(Some(nonce))
    }

    pub(super) fn encode_ack(&self) -> Result<Vec<u8>, CarrierError> {
        self.encode(None)
    }

    pub(super) fn decode_hello(bytes: &[u8]) -> Result<(Self, [u8; 32]), CarrierError> {
        let mut nonce = [0; 32];
        let frame = Self::decode(bytes, Some(&mut nonce))?;
        Ok((frame, nonce))
    }

    pub(super) fn decode_ack(bytes: &[u8]) -> Result<Self, CarrierError> {
        Self::decode(bytes, None)
    }

    pub(super) fn encode(&self, nonce: Option<&[u8; 32]>) -> Result<Vec<u8>, CarrierError> {
        check_handshake_receive_id(self.receive_id)?;
        if let Some(rate) = self.repair_rate {
            check_handshake_repair_rate(rate)?;
        }
        let mut out = Writer::new();
        self.write_fields(&mut out, nonce);
        out.raw(&self.signature.to_bytes());
        Ok(crate::wire::encode_message(
            HandshakeKind::carrying(&nonce) as u8,
            out.finish(),
        )?)
    }

    pub(super) fn decode(bytes: &[u8], nonce: Option<&mut [u8; 32]>) -> Result<Self, CarrierError> {
        let kind = HandshakeKind::carrying(&nonce);
        let (wire_kind, body) = crate::wire::decode_message(bytes)?;
        if wire_kind != kind as u8 {
            return Err(CarrierError::Protocol(kind.unexpected().into()));
        }
        let mut input = Reader::new(body);
        let identity = NodeId::from_bytes(input.raw()?);
        let public_key = identity::read_public_key(&mut input)?;
        if let Some(nonce) = nonce {
            *nonce = input.raw()?;
        }
        let receive_id = check_handshake_receive_id(input.u32()?)?;
        let capabilities = input.u32()?;
        let repair_rate = match input.remaining().len() {
            64 => None,
            66 => Some(check_handshake_repair_rate(input.u16()?)?),
            _ => return Err(CarrierError::Protocol(kind.invalid_extension().into())),
        };
        let signature = Signature::from_bytes(&input.raw()?);
        input.finish()?;
        Ok(Self {
            identity,
            public_key,
            receive_id,
            capabilities,
            repair_rate,
            signature,
        })
    }
}

pub(super) fn check_handshake_receive_id(id: u32) -> Result<u32, CarrierError> {
    if id == 0 {
        return Err(CarrierError::Protocol("zero receive id".into()));
    }
    Ok(id)
}

pub(super) fn check_handshake_repair_rate(rate: u16) -> Result<u16, CarrierError> {
    if rate == 0 || rate > crate::fec::MAX_RATE_MILLI {
        return Err(CarrierError::Protocol(
            "FEC repair rate exceeds limit".into(),
        ));
    }
    Ok(rate)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_id_is_bound_by_hello_signature() {
        let key = crate::identity::generate();
        let nonce = [3; 32];
        let mut hello = HandshakeFrame::sign(&key, &nonce, 7, CAP_RELIABLE_TOPOLOGY_STREAM, None);
        assert!(hello.verify(&nonce).is_ok());
        hello.receive_id = 8;
        assert!(hello.verify(&nonce).is_err());
    }

    #[test]
    fn hello_and_ack_use_fixed_width_rfc14_bodies() {
        let key = crate::identity::generate();
        let nonce = [9; 32];
        let hello = HandshakeFrame::sign(&key, &nonce, 11, CAP_RELIABLE_TOPOLOGY_STREAM, None);
        let encoded = hello.encode_hello(&nonce).unwrap();
        let (_, body) = crate::wire::decode_message(&encoded).unwrap();
        assert_eq!(body.len(), 16 + 32 + 32 + 4 + 4 + 64);

        let ack = HandshakeFrame::sign(&key, &nonce, 12, CAP_RELIABLE_TOPOLOGY_STREAM, None);
        let encoded = ack.encode_ack().unwrap();
        let (_, body) = crate::wire::decode_message(&encoded).unwrap();
        assert_eq!(body.len(), 16 + 32 + 4 + 4 + 64);

        let enabled =
            HandshakeFrame::sign(&key, &nonce, 13, CAP_RELIABLE_TOPOLOGY_STREAM, Some(750));
        let (decoded, decoded_nonce) =
            HandshakeFrame::decode_hello(&enabled.encode_hello(&nonce).unwrap()).unwrap();
        assert_eq!(decoded.repair_rate, Some(750));
        assert_eq!(decoded_nonce, nonce);
        assert!(decoded.verify(&nonce).is_ok());

        // Zero and oversized repair rates are never put on the wire.
        for rate in [0, crate::fec::MAX_RATE_MILLI + 1] {
            let frame =
                HandshakeFrame::sign(&key, &nonce, 14, CAP_RELIABLE_TOPOLOGY_STREAM, Some(rate));
            assert!(frame.encode_hello(&nonce).is_err());
            assert!(frame.encode_ack().is_err());
        }
    }

    #[test]
    fn hello_and_ack_codecs_reject_invalid_identity_extensions_and_trailing_data() {
        let key = crate::identity::generate();
        let nonce = [9; 32];
        // y = 2 is not on the Ed25519 curve.
        let mut invalid_point = [0; 32];
        invalid_point[0] = 2;
        let hello = HandshakeFrame::sign(&key, &nonce, 11, CAP_RELIABLE_TOPOLOGY_STREAM, None);
        let encoded = hello.encode_hello(&nonce).unwrap();
        assert!(HandshakeFrame::decode_hello(&[]).is_err());
        assert!(
            HandshakeFrame::decode_hello(&crate::wire::encode_message(2, vec![]).unwrap()).is_err()
        );

        let mut truncated = encoded.clone();
        truncated.truncate(truncated.len() - 1);
        assert!(HandshakeFrame::decode_hello(&truncated).is_err());

        let mut zero_id = encoded.clone();
        let id_offset = 3 + 16 + 32 + 32;
        zero_id[id_offset..id_offset + 4].fill(0);
        assert!(HandshakeFrame::decode_hello(&zero_id).is_err());

        let mut bad_extension = encoded.clone();
        bad_extension.insert(bad_extension.len() - 64, 1);
        assert!(HandshakeFrame::decode_hello(&bad_extension).is_err());

        let mut bad_key = encoded;
        bad_key[3 + 16..3 + 16 + 32].copy_from_slice(&invalid_point);
        assert!(matches!(
            HandshakeFrame::decode_hello(&bad_key),
            Err(CarrierError::Protocol(_))
        ));

        let ack = HandshakeFrame::sign(&key, &nonce, 12, CAP_RELIABLE_TOPOLOGY_STREAM, None);
        let encoded_ack = ack.encode_ack().unwrap();
        assert!(HandshakeFrame::decode_ack(&[]).is_err());
        assert!(
            HandshakeFrame::decode_ack(&crate::wire::encode_message(1, vec![]).unwrap()).is_err()
        );
        let mut truncated_ack = encoded_ack.clone();
        truncated_ack.truncate(truncated_ack.len() - 1);
        assert!(HandshakeFrame::decode_ack(&truncated_ack).is_err());
        let mut zero_ack_id = encoded_ack.clone();
        zero_ack_id[3 + 16 + 32..3 + 16 + 32 + 4].fill(0);
        assert!(HandshakeFrame::decode_ack(&zero_ack_id).is_err());
        let mut bad_ack_extension = encoded_ack.clone();
        bad_ack_extension.insert(bad_ack_extension.len() - 64, 1);
        assert!(HandshakeFrame::decode_ack(&bad_ack_extension).is_err());
        let mut bad_ack_key = encoded_ack;
        bad_ack_key[3 + 16..3 + 16 + 32].copy_from_slice(&invalid_point);
        assert!(HandshakeFrame::decode_ack(&bad_ack_key).is_err());
    }

    #[test]
    fn hello_ack_verifiers_cover_rejection_boundaries() {
        let key = crate::identity::generate();
        let nonce = [7; 32];
        let hello = HandshakeFrame::sign(&key, &nonce, 11, CAP_RELIABLE_TOPOLOGY_STREAM, Some(750));
        let encoded = hello.encode_hello(&nonce).unwrap();
        let rate_offset = 3 + 16 + 32 + 32 + 4 + 4;
        for rate in [0_u16, crate::fec::MAX_RATE_MILLI + 1] {
            let mut invalid = encoded.clone();
            invalid[rate_offset..rate_offset + 2].copy_from_slice(&rate.to_be_bytes());
            assert!(HandshakeFrame::decode_hello(&invalid).is_err());
        }

        let ack = HandshakeFrame::sign(&key, &nonce, 12, CAP_RELIABLE_TOPOLOGY_STREAM, Some(750));
        let encoded_ack = ack.encode_ack().unwrap();
        let ack_rate_offset = 3 + 16 + 32 + 4 + 4;
        for rate in [0_u16, crate::fec::MAX_RATE_MILLI + 1] {
            let mut invalid = encoded_ack.clone();
            invalid[ack_rate_offset..ack_rate_offset + 2].copy_from_slice(&rate.to_be_bytes());
            assert!(HandshakeFrame::decode_ack(&invalid).is_err());
        }
        assert!(ack.verify_from(&key.verifying_key(), &nonce).is_ok());
        let mut invalid_ack = ack;
        invalid_ack.identity = NodeId::from_bytes([0; 16]);
        assert!(
            invalid_ack
                .verify_from(&key.verifying_key(), &nonce)
                .is_err()
        );
    }

    #[test]
    fn hello_and_ack_encode_reject_zero_receive_ids() {
        let key = crate::identity::generate();
        let nonce = [4; 32];
        let frame = HandshakeFrame::sign(&key, &nonce, 0, CAP_RELIABLE_TOPOLOGY_STREAM, None);
        assert!(matches!(
            frame.encode_hello(&nonce),
            Err(CarrierError::Protocol(message)) if message == "zero receive id"
        ));
        assert!(matches!(
            frame.encode_ack(),
            Err(CarrierError::Protocol(message)) if message == "zero receive id"
        ));
    }

    #[test]
    fn hello_and_ack_decode_reject_unknown_extension_lengths() {
        let key = crate::identity::generate();
        let nonce = [6; 32];
        let hello = HandshakeFrame::sign(&key, &nonce, 11, CAP_RELIABLE_TOPOLOGY_STREAM, None);
        let encoded = hello.encode_hello(&nonce).unwrap();
        let (kind, body) = crate::wire::decode_message(&encoded).unwrap();
        assert_eq!(kind, 1);
        // Insert one byte between the fixed header and the signature so the
        // remaining length (65) matches neither the plain (64) nor the FEC
        // (66) extension form.  Re-framing keeps the wire length prefix
        // consistent, unlike a raw byte insertion into the encoded message.
        let mut extended = body.to_vec();
        extended.insert(extended.len() - 64, 0);
        let reframed = crate::wire::encode_message(1, extended).unwrap();
        assert!(matches!(
            HandshakeFrame::decode_hello(&reframed),
            Err(CarrierError::Protocol(message)) if message == "invalid hello FEC extension"
        ));
        let mut extended = body.to_vec();
        for _ in 0..3 {
            extended.insert(extended.len() - 64, 0);
        }
        let reframed = crate::wire::encode_message(1, extended).unwrap();
        assert!(matches!(
            HandshakeFrame::decode_hello(&reframed),
            Err(CarrierError::Protocol(message)) if message == "invalid hello FEC extension"
        ));

        let ack = HandshakeFrame::sign(&key, &nonce, 12, CAP_RELIABLE_TOPOLOGY_STREAM, None);
        let encoded = ack.encode_ack().unwrap();
        let (kind, body) = crate::wire::decode_message(&encoded).unwrap();
        assert_eq!(kind, 2);
        let mut extended = body.to_vec();
        extended.insert(extended.len() - 64, 0);
        let reframed = crate::wire::encode_message(2, extended).unwrap();
        assert!(matches!(
            HandshakeFrame::decode_ack(&reframed),
            Err(CarrierError::Protocol(message)) if message == "invalid acknowledgement FEC extension"
        ));
        assert!(matches!(
            HandshakeFrame::decode_hello(&encoded),
            Err(CarrierError::Protocol(message)) if message == "expected hello"
        ));
        assert!(matches!(
            HandshakeFrame::decode_ack(&hello.encode_hello(&nonce).unwrap()),
            Err(CarrierError::Protocol(message)) if message == "expected hello acknowledgement"
        ));
    }

    #[test]
    fn ack_verification_rejects_unexpected_keys_and_foreign_signatures() {
        let key = crate::identity::generate();
        let other = crate::identity::generate();
        let expected = key.verifying_key();
        let nonce = [8; 32];
        let ack = HandshakeFrame::sign(&key, &nonce, 12, CAP_RELIABLE_TOPOLOGY_STREAM, None);
        assert!(ack.verify_from(&expected, &nonce).is_ok());
        // A well-formed but unexpected key rejects the ack identity.
        assert!(matches!(
            ack.verify_from(&other.verifying_key(), &nonce),
            Err(CarrierError::Identity(message)) if message == "unexpected peer identity"
        ));
        // Zero and foreign signatures are rejected.
        let mut forged = ack.clone();
        forged.signature = Signature::from_bytes(&[0; 64]);
        assert!(matches!(
            forged.verify_from(&expected, &nonce),
            Err(CarrierError::Identity(_))
        ));
        forged.signature = other.sign(&ack.transcript(&nonce));
        assert!(matches!(
            forged.verify_from(&expected, &nonce),
            Err(CarrierError::Identity(_))
        ));
        // The acknowledgement is bound to the Hello nonce it answers.
        assert!(ack.verify_from(&expected, &[9; 32]).is_err());

        // A signature that omits the negotiated repair rate must not verify.
        let mut extended = ack;
        extended.repair_rate = Some(750);
        assert!(extended.verify(&nonce).is_err());
        let rated = HandshakeFrame::sign(&key, &nonce, 12, CAP_RELIABLE_TOPOLOGY_STREAM, Some(750));
        assert!(rated.verify(&nonce).is_ok());
    }

    #[test]
    fn receive_ids_are_nonzero_unique_and_reusable() {
        let mut ids = ReceiveIdAllocator::default();
        let first = ids.allocate().unwrap();
        let second = ids.allocate().unwrap();
        assert_ne!(first, 0);
        assert_ne!(first, second);
        ids.release(first);
        let reused = ids.allocate().unwrap();
        assert_ne!(reused, second);
    }
}
