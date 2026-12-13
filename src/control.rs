//! Binary QUIC control-plane messages.
use crate::{
    circuit::{CircuitId, OpenRequest},
    fec::FecReport,
    identity,
    priority::StreamClass,
    topology::LinkStateAdvertisement,
    wire::{self, Reader, Writer},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

pub const MAX_TOPOLOGY_SYNC_CHUNK_LSAS: usize = 512;

/// The reasons this node puts in an `OpenReject`. The wire field stays a raw
/// `u16`, so codes from other implementations still decode unchanged.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenRejectReason {
    Generic = 1,
    MissingNextHop = 7,
    /// The rejecting relay's own control admission was saturated; the
    /// source treats this as transient backpressure.
    LocalControlAdmission = 11,
}

impl From<OpenRejectReason> for u16 {
    fn from(reason: OpenRejectReason) -> Self {
        reason as u16
    }
}

impl TryFrom<u16> for OpenRejectReason {
    /// The unknown code.
    type Error = u16;

    fn try_from(code: u16) -> Result<Self, u16> {
        [
            Self::Generic,
            Self::MissingNextHop,
            Self::LocalControlAdmission,
        ]
        .into_iter()
        .find(|reason| *reason as u16 == code)
        .ok_or(code)
    }
}

/// The reasons a `CircuitBroken` may carry. The wire field stays a raw
/// `u16`; a receiver acts only on the codes listed here.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitBrokenReason {
    /// An outbound Link instance closed and its relay binding was reclaimed.
    LinkClosed = 1,
    /// A DATA frame arrived for a circuit without a receiver session.
    UnknownSession = 2,
    /// A RENEW did not match an accepted binding.
    RenewRejected = 3,
    /// A relay could not deliver a RENEW or RENEW_ACK to its next hop and
    /// aborted the binding.
    RelayFailure = 7,
}

impl From<CircuitBrokenReason> for u16 {
    fn from(reason: CircuitBrokenReason) -> Self {
        reason as u16
    }
}

impl TryFrom<u16> for CircuitBrokenReason {
    /// The unknown code.
    type Error = u16;

    fn try_from(code: u16) -> Result<Self, u16> {
        [
            Self::LinkClosed,
            Self::UnknownSession,
            Self::RenewRejected,
            Self::RelayFailure,
        ]
        .into_iter()
        .find(|reason| *reason as u16 == code)
        .ok_or(code)
    }
}

/// The wire kind of every control message. Signed messages also bind their
/// kind into the signature transcript, so it doubles as the signing domain.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlKind {
    Open = 16,
    OpenAck = 17,
    OpenReject = 18,
    Ping = 19,
    Pong = 20,
    CircuitClose = 21,
    CircuitRenew = 22,
    CircuitRenewAck = 23,
    CircuitBroken = 24,
    TopologySync = 25,
    TopologySyncAck = 26,
    TopologySyncRequest = 27,
    FecReport = 29,
}

impl TryFrom<u8> for ControlKind {
    type Error = wire::Error;

    fn try_from(kind: u8) -> Result<Self, wire::Error> {
        const ALL: [ControlKind; 13] = [
            ControlKind::Open,
            ControlKind::OpenAck,
            ControlKind::OpenReject,
            ControlKind::Ping,
            ControlKind::Pong,
            ControlKind::CircuitClose,
            ControlKind::CircuitRenew,
            ControlKind::CircuitRenewAck,
            ControlKind::CircuitBroken,
            ControlKind::TopologySync,
            ControlKind::TopologySyncAck,
            ControlKind::TopologySyncRequest,
            ControlKind::FecReport,
        ];
        ALL.into_iter()
            .find(|known| *known as u8 == kind)
            .ok_or(wire::Error::UnknownKind(kind))
    }
}

/// The signer of a circuit-lifecycle message and its signature over the
/// message transcript. On the wire it trails the signed fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedBy {
    pub public_key: VerifyingKey,
    pub signature: Signature,
}

impl SignedBy {
    fn write(&self, out: &mut Writer) {
        out.raw(self.public_key.as_bytes());
        out.raw(&self.signature.to_bytes());
    }

    fn read(input: &mut Reader<'_>) -> Result<Self, wire::Error> {
        Ok(Self {
            public_key: identity::read_public_key(input)?,
            signature: Signature::from_bytes(&input.raw()?),
        })
    }
}

#[derive(Debug, Clone)]
pub enum ControlMessage {
    /// Reliable topology protocol defined by RFC-0016. A QUIC uni stream
    /// carries exactly one of these messages.
    TopologySync {
        mode: TopologySyncMode,
        sync_id: u64,
        chunk_index: u16,
        chunk_count: u16,
        advertisements: Vec<LinkStateAdvertisement>,
    },
    TopologySyncAck {
        sync_id: u64,
    },
    TopologySyncRequest {
        reason: u16,
    },
    Open(OpenRequest),
    OpenAck {
        circuit_id: CircuitId,
        signed_by: SignedBy,
    },
    OpenReject {
        circuit_id: CircuitId,
        retryable: bool,
        reason_code: u16,
        signed_by: SignedBy,
    },
    CircuitClose {
        circuit_id: CircuitId,
        counter: u64,
        reason_code: u16,
        signed_by: SignedBy,
    },
    CircuitRenew {
        circuit_id: CircuitId,
        counter: u64,
        signed_by: SignedBy,
    },
    CircuitRenewAck {
        circuit_id: CircuitId,
        counter: u64,
        signed_by: SignedBy,
    },
    CircuitBroken {
        circuit_id: CircuitId,
        reason_code: u16,
        signed_by: SignedBy,
    },
    Ping,
    Pong,
    /// Link-local datagram loss feedback. This message is never relayed
    /// through a circuit or topology path.
    FecReport(FecReport),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopologySyncMode {
    Snapshot,
    Delta,
}

impl TopologySyncMode {
    fn encode(self) -> u8 {
        match self {
            Self::Snapshot => 0,
            Self::Delta => 1,
        }
    }

    fn decode(value: u8) -> Result<Self, wire::Error> {
        match value {
            0 => Ok(Self::Snapshot),
            1 => Ok(Self::Delta),
            _ => Err(wire::Error::Invalid("topology sync mode")),
        }
    }
}

/// A Snapshot has `chunk_count` ordered chunks; a Delta is a single chunk.
fn check_sync_chunk(
    mode: TopologySyncMode,
    chunk_index: u16,
    chunk_count: u16,
) -> Result<(), wire::Error> {
    let valid = match mode {
        TopologySyncMode::Snapshot => chunk_index < chunk_count,
        TopologySyncMode::Delta => (chunk_index, chunk_count) == (0, 1),
    };
    valid
        .then_some(())
        .ok_or(wire::Error::Invalid("topology sync chunk"))
}

fn check_fec_report(report: &FecReport) -> Result<(), wire::Error> {
    let valid = report.report_id != 0
        && report.samples != 0
        && report.loss_ppm <= 1_000_000
        && report.burst_milli >= 1_000;
    valid
        .then_some(())
        .ok_or(wire::Error::Invalid("FEC report"))
}

impl ControlMessage {
    pub fn kind(&self) -> ControlKind {
        match self {
            Self::TopologySync { .. } => ControlKind::TopologySync,
            Self::TopologySyncAck { .. } => ControlKind::TopologySyncAck,
            Self::TopologySyncRequest { .. } => ControlKind::TopologySyncRequest,
            Self::Open(_) => ControlKind::Open,
            Self::OpenAck { .. } => ControlKind::OpenAck,
            Self::OpenReject { .. } => ControlKind::OpenReject,
            Self::CircuitClose { .. } => ControlKind::CircuitClose,
            Self::CircuitRenew { .. } => ControlKind::CircuitRenew,
            Self::CircuitRenewAck { .. } => ControlKind::CircuitRenewAck,
            Self::CircuitBroken { .. } => ControlKind::CircuitBroken,
            Self::Ping => ControlKind::Ping,
            Self::Pong => ControlKind::Pong,
            Self::FecReport(_) => ControlKind::FecReport,
        }
    }

    /// The single source of a message's RFC-0017 stream class.
    pub fn stream_class(&self) -> StreamClass {
        match self {
            Self::TopologySync { .. } => StreamClass::Topology,
            Self::TopologySyncAck { .. } | Self::TopologySyncRequest { .. } => {
                StreamClass::TopologyRecovery
            }
            Self::Open(_)
            | Self::OpenAck { .. }
            | Self::OpenReject { .. }
            | Self::CircuitClose { .. }
            | Self::CircuitRenew { .. }
            | Self::CircuitRenewAck { .. }
            | Self::CircuitBroken { .. }
            | Self::Ping
            | Self::Pong
            | Self::FecReport(_) => StreamClass::Control,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, wire::Error> {
        let mut out = Writer::new();
        if let Some(signed_by) = self.write_fields(&mut out)? {
            signed_by.write(&mut out);
        }
        wire::encode_message(self.kind() as u8, out.finish())
    }

    /// Writes every field that precedes the signer, and returns the signer of
    /// a signed message.
    fn write_fields(&self, out: &mut Writer) -> Result<Option<&SignedBy>, wire::Error> {
        let signed_by = match self {
            Self::TopologySync {
                mode,
                sync_id,
                chunk_index,
                chunk_count,
                advertisements,
            } => {
                check_sync_chunk(*mode, *chunk_index, *chunk_count)?;
                if advertisements.len() > MAX_TOPOLOGY_SYNC_CHUNK_LSAS {
                    return Err(wire::Error::Length);
                }
                out.u8(mode.encode());
                out.u64(*sync_id);
                out.u16(*chunk_index);
                out.u16(*chunk_count);
                out.u16(u16::try_from(advertisements.len()).map_err(|_| wire::Error::Length)?);
                for advertisement in advertisements {
                    advertisement.encode_wire(out);
                }
                None
            }
            Self::TopologySyncAck { sync_id } => {
                out.u64(*sync_id);
                None
            }
            Self::TopologySyncRequest { reason } => {
                out.u16(*reason);
                None
            }
            Self::Open(request) => {
                out.raw(&request.encode_body());
                None
            }
            Self::Ping | Self::Pong => None,
            Self::FecReport(report) => {
                check_fec_report(report)?;
                out.u64(report.report_id);
                out.u32(report.samples);
                out.u32(report.loss_ppm);
                out.u16(report.burst_milli);
                None
            }
            Self::OpenAck {
                circuit_id,
                signed_by,
            } => {
                out.raw(&circuit_id.0);
                Some(signed_by)
            }
            Self::OpenReject {
                circuit_id,
                retryable,
                reason_code,
                signed_by,
            } => {
                out.raw(&circuit_id.0);
                out.u8(u8::from(*retryable));
                out.u16(*reason_code);
                Some(signed_by)
            }
            Self::CircuitClose {
                circuit_id,
                counter,
                reason_code,
                signed_by,
            } => {
                out.raw(&circuit_id.0);
                out.u64(*counter);
                out.u16(*reason_code);
                Some(signed_by)
            }
            Self::CircuitRenew {
                circuit_id,
                counter,
                signed_by,
            }
            | Self::CircuitRenewAck {
                circuit_id,
                counter,
                signed_by,
            } => {
                out.raw(&circuit_id.0);
                out.u64(*counter);
                Some(signed_by)
            }
            Self::CircuitBroken {
                circuit_id,
                reason_code,
                signed_by,
            } => {
                out.raw(&circuit_id.0);
                out.u16(*reason_code);
                Some(signed_by)
            }
        };
        Ok(signed_by)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, wire::Error> {
        let (kind, body) = wire::decode_message(bytes)?;
        let mut input = Reader::new(body);
        let message = match ControlKind::try_from(kind)? {
            ControlKind::Open => return Ok(Self::Open(OpenRequest::decode_body(body)?)),
            ControlKind::TopologySync => {
                let mode = TopologySyncMode::decode(input.u8()?)?;
                let sync_id = input.u64()?;
                let chunk_index = input.u16()?;
                let chunk_count = input.u16()?;
                check_sync_chunk(mode, chunk_index, chunk_count)?;
                let count = usize::from(input.u16()?);
                if count > MAX_TOPOLOGY_SYNC_CHUNK_LSAS {
                    return Err(wire::Error::Length);
                }
                let mut advertisements = Vec::with_capacity(count);
                for _ in 0..count {
                    advertisements.push(LinkStateAdvertisement::decode_wire(&mut input)?);
                }
                Self::TopologySync {
                    mode,
                    sync_id,
                    chunk_index,
                    chunk_count,
                    advertisements,
                }
            }
            ControlKind::TopologySyncAck => Self::TopologySyncAck {
                sync_id: input.u64()?,
            },
            ControlKind::TopologySyncRequest => Self::TopologySyncRequest {
                reason: input.u16()?,
            },
            ControlKind::Ping => Self::Ping,
            ControlKind::Pong => Self::Pong,
            ControlKind::FecReport => {
                let report = FecReport {
                    report_id: input.u64()?,
                    samples: input.u32()?,
                    loss_ppm: input.u32()?,
                    burst_milli: input.u16()?,
                };
                check_fec_report(&report)?;
                Self::FecReport(report)
            }
            ControlKind::OpenAck => Self::OpenAck {
                circuit_id: CircuitId(input.raw()?),
                signed_by: SignedBy::read(&mut input)?,
            },
            ControlKind::OpenReject => Self::OpenReject {
                circuit_id: CircuitId(input.raw()?),
                retryable: input.bool()?,
                reason_code: input.u16()?,
                signed_by: SignedBy::read(&mut input)?,
            },
            ControlKind::CircuitClose => Self::CircuitClose {
                circuit_id: CircuitId(input.raw()?),
                counter: input.u64()?,
                reason_code: input.u16()?,
                signed_by: SignedBy::read(&mut input)?,
            },
            ControlKind::CircuitRenew => Self::CircuitRenew {
                circuit_id: CircuitId(input.raw()?),
                counter: input.u64()?,
                signed_by: SignedBy::read(&mut input)?,
            },
            ControlKind::CircuitRenewAck => Self::CircuitRenewAck {
                circuit_id: CircuitId(input.raw()?),
                counter: input.u64()?,
                signed_by: SignedBy::read(&mut input)?,
            },
            ControlKind::CircuitBroken => Self::CircuitBroken {
                circuit_id: CircuitId(input.raw()?),
                reason_code: input.u16()?,
                signed_by: SignedBy::read(&mut input)?,
            },
        };
        input.finish()?;
        Ok(message)
    }

    /// The signer of a signed message and the bytes it signs: the kind, the
    /// signed fields and the signer key. OPEN_ACK signs the OPEN_REJECT field
    /// layout as a non-retryable rejection with reason 0.
    fn transcript(&self) -> Option<(&SignedBy, Vec<u8>)> {
        let mut out = Writer::new();
        out.u8(self.kind() as u8);
        let signed_by = self.write_fields(&mut out).ok()??;
        if let Self::OpenAck { .. } = self {
            out.u8(0);
            out.u16(0);
        }
        out.raw(signed_by.public_key.as_bytes());
        Some((signed_by, out.finish()))
    }

    /// Whether this is a signed message whose signature covers its transcript.
    pub fn verify(&self) -> bool {
        self.transcript().is_some_and(|(signed_by, transcript)| {
            identity::verify(&signed_by.public_key, &transcript, &signed_by.signature).is_ok()
        })
    }

    /// Builds a signed message: `message` is called once with a placeholder
    /// signature to derive the transcript, then with the real signature.
    fn signed(identity: &SigningKey, message: impl Fn(SignedBy) -> Self) -> Self {
        let unsigned = SignedBy {
            public_key: identity.verifying_key(),
            signature: Signature::from_bytes(&[0; 64]),
        };
        let (_, transcript) = message(unsigned)
            .transcript()
            .expect("lifecycle constructors build signed messages");
        message(SignedBy {
            signature: identity.sign(&transcript),
            ..unsigned
        })
    }

    pub fn open_ack(identity: &SigningKey, circuit_id: CircuitId) -> Self {
        Self::signed(identity, |signed_by| Self::OpenAck {
            circuit_id,
            signed_by,
        })
    }

    pub fn open_reject(
        identity: &SigningKey,
        circuit_id: CircuitId,
        retryable: bool,
        reason_code: u16,
    ) -> Self {
        Self::signed(identity, |signed_by| Self::OpenReject {
            circuit_id,
            retryable,
            reason_code,
            signed_by,
        })
    }

    pub fn circuit_close(
        identity: &SigningKey,
        circuit_id: CircuitId,
        counter: u64,
        reason_code: u16,
    ) -> Self {
        Self::signed(identity, |signed_by| Self::CircuitClose {
            circuit_id,
            counter,
            reason_code,
            signed_by,
        })
    }

    pub fn circuit_renew(identity: &SigningKey, circuit_id: CircuitId, counter: u64) -> Self {
        Self::signed(identity, |signed_by| Self::CircuitRenew {
            circuit_id,
            counter,
            signed_by,
        })
    }

    pub fn circuit_renew_ack(identity: &SigningKey, circuit_id: CircuitId, counter: u64) -> Self {
        Self::signed(identity, |signed_by| Self::CircuitRenewAck {
            circuit_id,
            counter,
            signed_by,
        })
    }

    pub fn circuit_broken(identity: &SigningKey, circuit_id: CircuitId, reason_code: u16) -> Self {
        Self::signed(identity, |signed_by| Self::CircuitBroken {
            circuit_id,
            reason_code,
            signed_by,
        })
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod golden_tests;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_topology_messages_leave_the_control_stream_class() {
        assert_eq!(ControlMessage::Ping.stream_class(), StreamClass::Control);
        assert_eq!(
            ControlMessage::TopologySyncAck { sync_id: 1 }.stream_class(),
            StreamClass::TopologyRecovery
        );
        assert_eq!(
            ControlMessage::TopologySyncRequest { reason: 0 }.stream_class(),
            StreamClass::TopologyRecovery
        );
        assert_eq!(
            ControlMessage::TopologySync {
                mode: TopologySyncMode::Snapshot,
                sync_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                advertisements: Vec::new(),
            }
            .stream_class(),
            StreamClass::Topology
        );
    }

    #[test]
    fn acknowledgements_are_binary_and_reject_trailing_bytes() {
        let id = CircuitId([9; 16]);
        let identity = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
        let encoded = ControlMessage::open_reject(&identity, id, true, 7)
            .encode()
            .unwrap();
        assert_eq!(&encoded[..3], &[18, 0, 115]);
        let ControlMessage::OpenReject {
            circuit_id,
            retryable,
            reason_code,
            ..
        } = ControlMessage::decode(&encoded).unwrap()
        else {
            panic!("wrong control message")
        };
        assert_eq!(circuit_id, id);
        assert!(retryable);
        assert_eq!(reason_code, 7);
        assert!(ControlMessage::decode(&encoded).unwrap().verify());
        let mut trailing = encoded;
        trailing.push(0);
        assert!(matches!(
            ControlMessage::decode(&trailing),
            Err(wire::Error::Trailing)
        ));
    }

    #[test]
    fn renew_and_close_are_signed_and_tampering_is_rejected() {
        let identity = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let renew = ControlMessage::circuit_renew(&identity, CircuitId([2; 16]), 1);
        assert!(renew.verify());
        let mut wire = renew.encode().unwrap();
        *wire.last_mut().unwrap() ^= 1;
        assert!(!ControlMessage::decode(&wire).unwrap().verify());
        let close = ControlMessage::circuit_close(&identity, CircuitId([2; 16]), 1, 9);
        assert!(close.verify());
        let broken = ControlMessage::circuit_broken(&identity, CircuitId([2; 16]), 9);
        assert!(broken.verify());
        let invalidation = ControlMessage::circuit_broken(&identity, CircuitId([2; 16]), 2);
        assert!(invalidation.verify());
        let decoded = ControlMessage::decode(&invalidation.encode().unwrap()).unwrap();
        let ControlMessage::CircuitBroken {
            circuit_id: decoded_id,
            reason_code: decoded_reason,
            ..
        } = decoded
        else {
            panic!("wrong control message");
        };
        assert_eq!(decoded_id, CircuitId([2; 16]));
        assert_eq!(decoded_reason, 2);
        let mut invalidation_wire = invalidation.encode().unwrap();
        *invalidation_wire.last_mut().unwrap() ^= 1;
        assert!(!ControlMessage::decode(&invalidation_wire).unwrap().verify());
    }

    #[test]
    fn reason_codes_map_exactly_and_keep_unknown_codes() {
        for (reason, code) in [
            (OpenRejectReason::Generic, 1),
            (OpenRejectReason::MissingNextHop, 7),
            (OpenRejectReason::LocalControlAdmission, 11),
        ] {
            assert_eq!(u16::from(reason), code);
            assert_eq!(OpenRejectReason::try_from(code), Ok(reason));
        }
        for (reason, code) in [
            (CircuitBrokenReason::LinkClosed, 1),
            (CircuitBrokenReason::UnknownSession, 2),
            (CircuitBrokenReason::RenewRejected, 3),
            (CircuitBrokenReason::RelayFailure, 7),
        ] {
            assert_eq!(u16::from(reason), code);
            assert_eq!(CircuitBrokenReason::try_from(code), Ok(reason));
        }
        assert_eq!(OpenRejectReason::try_from(0x0102), Err(0x0102));
        assert_eq!(CircuitBrokenReason::try_from(9), Err(9));

        // An unknown code still decodes into the raw wire field.
        let identity = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let encoded = ControlMessage::circuit_broken(&identity, CircuitId([1; 16]), 9)
            .encode()
            .unwrap();
        assert!(matches!(
            ControlMessage::decode(&encoded).unwrap(),
            ControlMessage::CircuitBroken { reason_code: 9, .. }
        ));
    }

    #[test]
    fn signed_control_messages_are_domain_separated_by_wire_kind() {
        let identity = ed25519_dalek::SigningKey::from_bytes(&[12; 32]);
        let circuit_id = CircuitId([44; 16]);
        let ack = ControlMessage::open_ack(&identity, circuit_id);
        let ControlMessage::OpenAck { signed_by, .. } = ack else {
            unreachable!();
        };
        assert!(
            !ControlMessage::OpenReject {
                circuit_id,
                retryable: false,
                reason_code: 0,
                signed_by,
            }
            .verify()
        );

        let renew = ControlMessage::circuit_renew(&identity, circuit_id, 1);
        let ControlMessage::CircuitRenew { signed_by, .. } = renew else {
            unreachable!();
        };
        assert!(
            !ControlMessage::CircuitRenewAck {
                circuit_id,
                counter: 1,
                signed_by,
            }
            .verify()
        );
    }

    #[test]
    fn reliable_topology_messages_round_trip_and_enforce_chunk_bounds() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[6; 32]);
        let origin = crate::identity::NodeId::of(&key.verifying_key());
        let advertisement = LinkStateAdvertisement::new(origin, &key, 7, 100, vec![]);
        let message = ControlMessage::TopologySync {
            mode: TopologySyncMode::Snapshot,
            sync_id: 9,
            chunk_index: 0,
            chunk_count: 1,
            advertisements: vec![advertisement],
        };
        let encoded = message.encode().unwrap();
        assert!(matches!(
            ControlMessage::decode(&encoded),
            Ok(ControlMessage::TopologySync {
                mode: TopologySyncMode::Snapshot,
                sync_id: 9,
                chunk_index: 0,
                chunk_count: 1,
                ..
            })
        ));
        assert!(
            ControlMessage::TopologySync {
                mode: TopologySyncMode::Delta,
                sync_id: 1,
                chunk_index: 1,
                chunk_count: 2,
                advertisements: vec![],
            }
            .encode()
            .is_err()
        );
    }

    #[test]
    fn fec_reports_are_bounded_and_round_trip() {
        let report = crate::fec::FecReport {
            report_id: 7,
            samples: 128,
            loss_ppm: 25_000,
            burst_milli: 1_500,
        };
        let ControlMessage::FecReport(decoded) =
            ControlMessage::decode(&ControlMessage::FecReport(report).encode().unwrap()).unwrap()
        else {
            panic!("wrong control message");
        };
        assert_eq!(decoded, report);
        assert!(
            ControlMessage::FecReport(crate::fec::FecReport {
                report_id: 0,
                ..report
            })
            .encode()
            .is_err()
        );
    }

    #[test]
    fn control_codecs_reject_invalid_kinds_bounds_and_signatures() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[19; 32]);
        let origin = crate::identity::NodeId::of(&key.verifying_key());
        let advertisement = LinkStateAdvertisement::new(origin, &key, 1, 100, vec![]);
        let topology = ControlMessage::TopologySync {
            mode: TopologySyncMode::Snapshot,
            sync_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            advertisements: vec![advertisement.clone()],
        };
        let mut invalid_mode = topology.encode().unwrap();
        invalid_mode[3] = 2;
        assert_eq!(
            ControlMessage::decode(&invalid_mode).unwrap_err(),
            wire::Error::Invalid("topology sync mode")
        );
        assert!(
            ControlMessage::TopologySync {
                mode: TopologySyncMode::Snapshot,
                sync_id: 1,
                chunk_index: 0,
                chunk_count: 0,
                advertisements: vec![],
            }
            .encode()
            .is_err()
        );
        assert!(
            ControlMessage::TopologySync {
                mode: TopologySyncMode::Snapshot,
                sync_id: 1,
                chunk_index: 0,
                chunk_count: 1,
                advertisements: vec![advertisement; MAX_TOPOLOGY_SYNC_CHUNK_LSAS + 1],
            }
            .encode()
            .is_err()
        );
        let mut invalid_delta = topology.encode().unwrap();
        invalid_delta[3] = TopologySyncMode::Delta.encode();
        invalid_delta[14..16].copy_from_slice(&2_u16.to_be_bytes());
        assert!(ControlMessage::decode(&invalid_delta).is_err());

        let mut invalid_count = topology.encode().unwrap();
        invalid_count[16..18].copy_from_slice(&0_u16.to_be_bytes());
        assert!(ControlMessage::decode(&invalid_count).is_err());
        let mut oversized_count = topology.encode().unwrap();
        oversized_count[16..18].copy_from_slice(
            &(u16::try_from(MAX_TOPOLOGY_SYNC_CHUNK_LSAS + 1).expect("test bound fits in u16"))
                .to_be_bytes(),
        );
        assert!(ControlMessage::decode(&oversized_count).is_err());

        let mut invalid_fec = ControlMessage::FecReport(crate::fec::FecReport {
            report_id: 1,
            samples: 1,
            loss_ppm: 0,
            burst_milli: 1_000,
        })
        .encode()
        .unwrap();
        invalid_fec[3..11].fill(0);
        assert!(ControlMessage::decode(&invalid_fec).is_err());
        assert_eq!(
            ControlMessage::decode(&wire::encode_message(99, Vec::new()).unwrap()).unwrap_err(),
            wire::Error::UnknownKind(99)
        );

        let id = CircuitId([19; 16]);
        assert!(!ControlMessage::Ping.verify());
        let forged = SignedBy {
            public_key: key.verifying_key(),
            signature: Signature::from_bytes(&[0; 64]),
        };
        for message in [
            ControlMessage::OpenAck {
                circuit_id: id,
                signed_by: forged,
            },
            ControlMessage::CircuitClose {
                circuit_id: id,
                counter: 1,
                reason_code: 1,
                signed_by: forged,
            },
            ControlMessage::CircuitRenew {
                circuit_id: id,
                counter: 1,
                signed_by: forged,
            },
            ControlMessage::CircuitBroken {
                circuit_id: id,
                reason_code: 1,
                signed_by: forged,
            },
        ] {
            assert!(!message.verify(), "{message:?}");
        }

        // A signer key that is not a curve point is malformed input.
        let mut invalid_key = ControlMessage::open_ack(&key, id).encode().unwrap();
        invalid_key[3 + 16..3 + 16 + 32].copy_from_slice(&{
            let mut point = [0; 32];
            point[0] = 2;
            point
        });
        assert_eq!(
            ControlMessage::decode(&invalid_key).unwrap_err(),
            wire::Error::Invalid("Ed25519 public key")
        );
    }

    #[test]
    fn topology_sync_decode_rejects_zero_chunk_count() {
        let mut body = Writer::new();
        body.u8(TopologySyncMode::Snapshot.encode());
        body.u64(1);
        body.u16(0);
        body.u16(0);
        let encoded = wire::encode_message(25, body.finish()).unwrap();
        assert_eq!(
            ControlMessage::decode(&encoded).unwrap_err(),
            wire::Error::Invalid("topology sync chunk")
        );
    }
}
