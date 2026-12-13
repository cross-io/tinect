//! Opaque relay forwarding over circuit labels.

use crate::{
    carrier::CarrierError,
    circuit::{CircuitId, LabelTable},
    crypto,
};
use tokio::sync::mpsc;

/// Relay one opaque frame and return its CircuitId when the local label table
/// has no binding.  The caller can turn that classification failure into an
/// authenticated upstream feedback message without exposing the payload.
pub async fn relay_once_with_feedback(
    receiver: &mut mpsc::Receiver<Vec<u8>>,
    labels: &parking_lot::RwLock<LabelTable>,
) -> Result<Option<CircuitId>, CarrierError> {
    let payload = receiver
        .recv()
        .await
        .ok_or_else(|| CarrierError::Protocol("physical payload dispatcher stopped".into()))?;
    let circuit_id = crypto::frame_circuit_id(payload.as_ref())
        .map_err(|e| CarrierError::Protocol(format!("invalid forwarded frame: {e}")))?;
    let Some(binding) = labels.read().forward(circuit_id) else {
        return Ok(Some(circuit_id));
    };
    // The relay binding authenticates the circuit and owns the next hop, but
    // never caches an end-to-end OPEN MTU.  The outgoing carrier performs the
    // exact current wire-length preflight and remains the final authority.
    binding.outgoing.send_forward(payload.as_ref())?;
    Ok(None)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        control::ControlMessage,
        link::{LinkError, LinkHandle},
        test_support::TestLink,
    };
    use std::sync::Arc;

    fn encrypted_frame(circuit_id: CircuitId) -> Vec<u8> {
        let mut sender = crate::crypto::SenderSession::from_key(
            circuit_id,
            chacha20poly1305::Key::from([7; 32]),
        );
        sender.encrypt(b"opaque").unwrap().to_vec()
    }

    #[tokio::test]
    async fn relay_reports_closed_receivers_and_truncated_frames() {
        let (tx, mut receiver) = mpsc::channel(1);
        drop(tx);
        assert!(matches!(
            relay_once_with_feedback(&mut receiver, &parking_lot::RwLock::new(LabelTable::default()))
                .await,
            Err(CarrierError::Protocol(message))
                if message == "physical payload dispatcher stopped"
        ));

        let (tx, mut receiver) = mpsc::channel(1);
        tx.send(vec![0; 15]).await.unwrap();
        assert!(matches!(
            relay_once_with_feedback(&mut receiver, &parking_lot::RwLock::new(LabelTable::default()))
                .await,
            Err(CarrierError::Protocol(message))
                if message == "invalid forwarded frame: encrypted frame is truncated"
        ));
    }

    #[tokio::test]
    async fn relay_classifies_unknown_labels() {
        let circuit_id = CircuitId([3; 16]);
        let (tx, mut receiver) = mpsc::channel(1);
        tx.send(encrypted_frame(circuit_id)).await.unwrap();

        let labels = parking_lot::RwLock::new(LabelTable::default());
        assert!(matches!(
            relay_once_with_feedback(&mut receiver, &labels).await,
            Ok(Some(unknown)) if unknown == circuit_id
        ));
    }

    #[tokio::test]
    async fn relay_forwards_bound_frames_and_propagates_send_errors() {
        let circuit_id = CircuitId([4; 16]);
        let outgoing = Arc::new(TestLink::new(
            "relay-test",
            crate::test_support::node("relay-test-identity"),
            1,
        ));
        assert_eq!(outgoing.peer_name(), "relay-test");
        assert_eq!(
            outgoing.peer_identity(),
            crate::test_support::node("relay-test-identity")
        );
        assert_eq!(outgoing.instance(), 1);
        assert!(outgoing.is_healthy());
        outgoing.send_control(&ControlMessage::Ping).await.unwrap();
        let mut labels = LabelTable::default();
        labels.install(circuit_id, outgoing.clone()).unwrap();
        let labels = parking_lot::RwLock::new(labels);

        let frame = encrypted_frame(circuit_id);
        let (tx, mut receiver) = mpsc::channel(1);
        tx.send(frame.clone()).await.unwrap();
        assert!(matches!(
            relay_once_with_feedback(&mut receiver, &labels).await,
            Ok(None)
        ));
        assert_eq!(outgoing.forwarded(), [frame]);

        let failing = Arc::new(
            TestLink::new(
                "relay-test",
                crate::test_support::node("relay-test-identity"),
                1,
            )
            .with_forward_outcomes([Err(LinkError::AdmissionRejected)]),
        );
        let mut labels = LabelTable::default();
        labels.install(circuit_id, failing).unwrap();
        let labels = parking_lot::RwLock::new(labels);
        let (tx, mut receiver) = mpsc::channel(1);
        tx.send(encrypted_frame(circuit_id)).await.unwrap();
        assert!(matches!(
            relay_once_with_feedback(&mut receiver, &labels).await,
            Err(CarrierError::AdmissionRejected)
        ));
    }
}
