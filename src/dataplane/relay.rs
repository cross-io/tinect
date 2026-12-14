//! Opaque relay forwarding over circuit labels.

use crate::{
    circuit::CircuitId,
    crypto,
    link::{LinkError, LinkRef},
};
use thiserror::Error;
use tokio::sync::mpsc;

/// Why one relay step did not forward its frame.
#[derive(Debug, Error)]
pub enum RelayError {
    #[error("physical payload dispatcher stopped")]
    Stopped,
    #[error("invalid forwarded frame: {0}")]
    MalformedFrame(crypto::CryptoError),
    /// No relay label names a next hop for the frame's circuit. The caller
    /// can turn this into authenticated upstream feedback without exposing
    /// the payload.
    #[error("no relay label for circuit {0:?}")]
    UnknownLabel(CircuitId),
    #[error(transparent)]
    Forward(#[from] LinkError),
}

/// Relay one opaque frame to the next hop its circuit label names.
pub async fn relay_once(
    receiver: &mut mpsc::Receiver<Vec<u8>>,
    next_hop: impl Fn(CircuitId) -> Option<LinkRef>,
) -> Result<(), RelayError> {
    let payload = receiver.recv().await.ok_or(RelayError::Stopped)?;
    let circuit_id =
        crypto::frame_circuit_id(payload.as_ref()).map_err(RelayError::MalformedFrame)?;
    let outgoing = next_hop(circuit_id).ok_or(RelayError::UnknownLabel(circuit_id))?;
    // The relay binding authenticates the circuit and owns the next hop, but
    // never caches an end-to-end OPEN MTU.  The outgoing carrier performs the
    // exact current wire-length preflight and remains the final authority.
    outgoing.send_forward(payload.as_ref())?;
    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{control::ControlMessage, link::LinkHandle, test_support::TestLink};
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
            relay_once(&mut receiver, |_| None).await,
            Err(RelayError::Stopped)
        ));

        let (tx, mut receiver) = mpsc::channel(1);
        tx.send(vec![0; 15]).await.unwrap();
        assert!(matches!(
            relay_once(&mut receiver, |_| None).await,
            Err(RelayError::MalformedFrame(crypto::CryptoError::Truncated))
        ));
    }

    #[tokio::test]
    async fn relay_classifies_unknown_labels() {
        let circuit_id = CircuitId([3; 16]);
        let (tx, mut receiver) = mpsc::channel(1);
        tx.send(encrypted_frame(circuit_id)).await.unwrap();

        assert!(matches!(
            relay_once(&mut receiver, |_| None).await,
            Err(RelayError::UnknownLabel(unknown)) if unknown == circuit_id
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
        let next_hop = |link: LinkRef| move |id| (id == circuit_id).then(|| link.clone());

        let frame = encrypted_frame(circuit_id);
        let (tx, mut receiver) = mpsc::channel(1);
        tx.send(frame.clone()).await.unwrap();
        assert!(matches!(
            relay_once(&mut receiver, next_hop(outgoing.clone())).await,
            Ok(())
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
        let (tx, mut receiver) = mpsc::channel(1);
        tx.send(encrypted_frame(circuit_id)).await.unwrap();
        assert!(matches!(
            relay_once(&mut receiver, next_hop(failing)).await,
            Err(RelayError::Forward(LinkError::AdmissionRejected))
        ));
    }

    #[tokio::test]
    async fn relay_reports_unknown_label_without_touching_payload() {
        let id = CircuitId([21; 16]);
        let mut sender = crypto::SenderSession::from_key(id, chacha20poly1305::Key::from([4; 32]));
        let frame = sender.encrypt(b"opaque").unwrap().to_vec();
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(frame.clone()).await.unwrap();
        assert!(matches!(
            relay_once(&mut rx, |_| None).await,
            Err(RelayError::UnknownLabel(unknown)) if unknown == id
        ));
        assert_eq!(crypto::frame_circuit_id(&frame).unwrap(), id);
    }
}
