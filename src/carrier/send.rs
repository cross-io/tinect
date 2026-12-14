//! The one datagram send pipeline every Physical payload takes: budget
//! check, RFC-0017 admission, sealing, and the carrier write.

use super::{CarrierError, Link, LinkCarrier, monotonic_millis, underlay::BareSendError};
use crate::{
    mtu::BARE_RECEIVE_ID_LEN,
    physical::{PhysicalError, PhysicalPayload, PhysicalSession},
    priority::PriorityClass,
};
use std::sync::atomic::Ordering;

impl Link {
    /// Seal and transmit a versioned physical-link payload. All overlay
    /// DATAGRAM users must use this rather than raw QUIC DATAGRAMs.
    pub fn send_physical(&self, payload: PhysicalPayload) -> Result<(), CarrierError> {
        let (class, probe_target) = match &payload {
            PhysicalPayload::Forward(frame) => return self.send_forward(frame),
            PhysicalPayload::FecSource { .. } | PhysicalPayload::FecRepair { .. }
                if !self.fec.enabled =>
            {
                return Err(CarrierError::Protocol(
                    "FEC payload on a Link without negotiated FEC".into(),
                ));
            }
            PhysicalPayload::Probe { target_len, .. } => (PriorityClass::D0, Some(*target_len)),
            PhysicalPayload::ProbeAck { .. } => (PriorityClass::D0, None),
            PhysicalPayload::Keepalive => (PriorityClass::D1, None),
            PhysicalPayload::FecSource { .. } | PhysicalPayload::FecRepair { .. } => {
                (PriorityClass::D2, None)
            }
        };
        let physical_len = payload
            .wire_len()
            .map_err(|error| CarrierError::Protocol(error.to_string()))?;
        self.transmit(class, physical_len, probe_target, |session| {
            session.seal(&payload)
        })?;
        if matches!(payload, PhysicalPayload::FecRepair { .. }) {
            self.counters.fec_tx_repairs.inc();
        }
        Ok(())
    }

    /// Seal and transmit an existing end-to-end encrypted forward frame.
    ///
    /// The caller retains ownership, which is important for sender retries and
    /// broadcast subscribers: physical forwarding never needs a separate
    /// owned copy of the input frame.
    pub fn send_forward(&self, frame: &[u8]) -> Result<(), CarrierError> {
        if self.fec.enabled {
            return self.send_fec_source_batch(frame);
        }
        if frame.len() < crate::crypto::FRAME_OVERHEAD {
            return Err(CarrierError::Protocol(
                "physical payload is truncated".into(),
            ));
        }
        let physical_len = crate::physical::FORWARD_OVERHEAD.saturating_add(frame.len());
        self.transmit(PriorityClass::D2, physical_len, None, |session| {
            session.seal_forward(frame)
        })
    }

    /// Returns the carrier-local payload capacity for one sealed Physical
    /// frame. For full QUIC this is Quinn's application DATAGRAM limit (not
    /// its DPLPMTUD path-payload limit); for bare UDP it is the Physical-frame
    /// limit after removing the receive-id header. The caller still adds the
    /// receive-id when checking bare wire length.
    pub fn max_datagram_size(&self) -> Option<usize> {
        match &self.carrier {
            LinkCarrier::Quic { .. } => self.connection.max_datagram_size(),
            LinkCarrier::BareUdp { pmtu, .. } => Some(pmtu.physical_capacity()),
        }
    }

    /// Run one frame of `physical_len` bytes through the pipeline. The budget
    /// check comes first so a rejected frame consumes neither admission nor a
    /// PhysicalSession sequence; the carrier write re-checks it
    /// authoritatively because PMTU can change in between.
    fn transmit(
        &self,
        class: PriorityClass,
        physical_len: usize,
        probe_target: Option<u16>,
        seal: impl FnOnce(&PhysicalSession) -> Result<Vec<u8>, PhysicalError>,
    ) -> Result<(), CarrierError> {
        self.check_wire_size(physical_len, probe_target)?;
        if !self.priority.try_admit_datagram(class) {
            self.counters.tx_queue_drops.inc();
            self.counters.datagram_admission_rejections.inc();
            return Err(CarrierError::AdmissionRejected);
        }
        let frame = seal(&self.physical).map_err(|e| CarrierError::Protocol(e.to_string()))?;
        self.write_frame(frame, probe_target)?;
        self.last_tx_millis
            .store(monotonic_millis(), Ordering::Relaxed);
        Ok(())
    }

    /// Check a frame of `physical_len` bytes against the carrier's current
    /// wire budget. A probe must instead match its own target exactly.
    fn check_wire_size(
        &self,
        physical_len: usize,
        probe_target: Option<u16>,
    ) -> Result<(), CarrierError> {
        let (size, limit) = match &self.carrier {
            LinkCarrier::Quic { .. } => (
                physical_len,
                self.connection.max_datagram_size().unwrap_or(usize::MAX),
            ),
            LinkCarrier::BareUdp { pmtu, .. } => {
                let size = physical_len.saturating_add(BARE_RECEIVE_ID_LEN);
                let limit = match probe_target {
                    Some(target_len) => {
                        pmtu.check_probe(target_len, size)?;
                        usize::from(pmtu.target_upper)
                    }
                    None => pmtu.wire_capacity(),
                };
                (size, limit)
            }
        };
        if size > limit {
            self.counters.datagram_wire_oversize.inc();
            return Err(CarrierError::DatagramTooLarge { size, limit });
        }
        Ok(())
    }

    fn write_frame(&self, frame: Vec<u8>, probe_target: Option<u16>) -> Result<(), CarrierError> {
        let LinkCarrier::BareUdp {
            socket,
            remote,
            destination_receive_id,
            pmtu,
            ..
        } = &self.carrier
        else {
            return self.send_datagram(frame);
        };
        self.check_wire_size(frame.len(), probe_target)?;
        let mut wire = Vec::with_capacity(frame.len() + BARE_RECEIVE_ID_LEN);
        wire.push(frame[0]);
        wire.extend_from_slice(&destination_receive_id.to_be_bytes());
        wire.extend_from_slice(&frame[1..]);
        match socket.send(*remote, &wire) {
            Ok(_) => {
                self.counters.tx_datagrams.inc();
                self.counters.tx_bytes.add(wire.len() as u64);
                Ok(())
            }
            Err(BareSendError::Oversize) => {
                self.counters.datagram_wire_oversize.inc();
                Err(CarrierError::DatagramTooLarge {
                    size: wire.len(),
                    limit: pmtu.wire_capacity(),
                })
            }
            Err(BareSendError::Backpressure) => Err(CarrierError::AdmissionRejected),
            Err(BareSendError::Io(error)) => Err(match error.raw_os_error() {
                Some(errno) => CarrierError::LocalIo(errno),
                None => CarrierError::Protocol(error.to_string()),
            }),
        }
    }

    pub(super) fn send_datagram(&self, payload: Vec<u8>) -> Result<(), CarrierError> {
        let size = payload.len();
        let limit = self.max_datagram_size();
        if let Some(limit) = limit
            && size > limit
        {
            self.counters.datagram_wire_oversize.inc();
            return Err(CarrierError::DatagramTooLarge { size, limit });
        }
        if let Err(error) = self.connection.send_datagram(payload.into()) {
            let error =
                classify_quic_datagram_error(error, size, self.max_datagram_size().or(limit));
            if matches!(error, CarrierError::DatagramTooLarge { .. }) {
                self.counters.datagram_wire_oversize.inc();
            }
            self.counters.tx_errors.inc();
            return Err(error);
        }
        self.counters.tx_datagrams.inc();
        self.counters.tx_bytes.add(size as u64);
        Ok(())
    }
}

fn classify_quic_datagram_error(
    error: quinn::SendDatagramError,
    size: usize,
    limit: Option<usize>,
) -> CarrierError {
    match error {
        quinn::SendDatagramError::TooLarge => CarrierError::DatagramTooLarge {
            size,
            limit: limit.unwrap_or_else(|| size.saturating_sub(1)),
        },
        quinn::SendDatagramError::ConnectionLost(error) => CarrierError::Quinn(error),
        quinn::SendDatagramError::UnsupportedByPeer => {
            CarrierError::Protocol("QUIC DATAGRAM is not supported by the peer".into())
        }
        quinn::SendDatagramError::Disabled => {
            CarrierError::Protocol("QUIC DATAGRAM support is disabled".into())
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_too_large_is_a_local_datagram_rejection() {
        let error =
            classify_quic_datagram_error(quinn::SendDatagramError::TooLarge, 1_201, Some(1_200));
        assert!(error.is_local_datagram_rejection());
        assert!(matches!(
            error,
            CarrierError::DatagramTooLarge {
                size: 1_201,
                limit: 1_200
            }
        ));
    }

    #[test]
    fn quic_datagram_disable_is_not_a_local_rejection() {
        let error =
            classify_quic_datagram_error(quinn::SendDatagramError::Disabled, 1_201, Some(1_200));
        assert!(!error.is_local_datagram_rejection());
        assert!(matches!(error, CarrierError::Protocol(_)));
    }

    #[test]
    fn quic_connection_loss_remains_fatal() {
        let error = classify_quic_datagram_error(
            quinn::SendDatagramError::ConnectionLost(quinn::ConnectionError::TimedOut),
            1_201,
            Some(1_200),
        );
        assert!(!error.is_local_datagram_rejection());
        assert!(matches!(error, CarrierError::Quinn(_)));
    }

    #[test]
    fn quic_datagram_unsupported_by_peer_is_a_protocol_error() {
        let error = classify_quic_datagram_error(
            quinn::SendDatagramError::UnsupportedByPeer,
            1_201,
            Some(1_200),
        );
        assert!(!error.is_local_datagram_rejection());
        assert!(matches!(error, CarrierError::Protocol(_)));
    }

    #[test]
    fn quic_too_large_without_a_limit_reports_one_byte_less() {
        assert!(matches!(
            classify_quic_datagram_error(quinn::SendDatagramError::TooLarge, 1400, None),
            CarrierError::DatagramTooLarge {
                size: 1400,
                limit: 1399
            }
        ));
    }
}
