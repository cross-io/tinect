//! Link counters exported through daemon status.

use super::pmtu::PmtuFailureReason;
use crate::fec::{Delivery, DeliveryOrigin};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Default, Serialize)]
pub struct LinkMetrics {
    pub tx_datagrams: u64,
    pub tx_bytes: u64,
    pub rx_datagrams: u64,
    pub rx_bytes: u64,
    pub datagram_max_size: u64,
    pub datagram_queue_drops: u64,
    pub datagram_wire_oversize: u64,
    pub stream_admission_rejections: u64,
    pub datagram_admission_rejections: u64,
    pub forward_queue_drops: u64,
    pub datagram_send_errors: u64,
    pub pmtu_local_oversize: u64,
    pub pmtu_queue_pressure: u64,
    pub pmtu_ack_timeouts: u64,
    pub pmtu_peer_teardowns: u64,
    pub pmtu_protocol_errors: u64,
    pub fec_enabled: bool,
    pub fec_repair_rate_milli: u16,
    pub fec_loss_ppm: u64,
    pub fec_loss_samples: u64,
    pub fec_tx_repairs: u64,
    pub fec_rx_sources: u64,
    pub fec_rx_repairs: u64,
    pub fec_recovered: u64,
    pub fec_lost: u64,
    pub fec_discarded: u64,
    pub fec_rate_limited: u64,
    pub fec_reordered: u64,
    pub fec_invalid: u64,
    pub fec_feedback_sent: u64,
    pub fec_feedback_retries: u64,
}

/// A monotonically increasing statistic. Relaxed ordering: counters are
/// diagnostics and never synchronize other state.
#[derive(Debug, Default)]
pub(super) struct Counter(AtomicU64);

impl Counter {
    pub(super) fn inc(&self) {
        self.add(1);
    }

    pub(super) fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    /// Overwrite a counter mirrored from a cumulative source.
    pub(super) fn set(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }

    pub(super) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// The per-Link statistics behind [`LinkMetrics`].
#[derive(Debug, Default)]
pub(super) struct LinkCounters {
    pub(super) tx_datagrams: Counter,
    pub(super) tx_bytes: Counter,
    pub(super) tx_queue_drops: Counter,
    pub(super) datagram_wire_oversize: Counter,
    pub(super) stream_admission_rejections: Counter,
    pub(super) datagram_admission_rejections: Counter,
    pub(super) forward_queue_drops: Counter,
    pub(super) tx_errors: Counter,
    pub(super) pmtu_local_oversize: Counter,
    pub(super) pmtu_queue_pressure: Counter,
    pub(super) pmtu_ack_timeouts: Counter,
    pub(super) pmtu_peer_teardowns: Counter,
    pub(super) pmtu_protocol_errors: Counter,
    pub(super) rx_datagrams: Counter,
    pub(super) rx_bytes: Counter,
    pub(super) fec_tx_repairs: Counter,
    pub(super) fec_rx_sources: Counter,
    pub(super) fec_rx_repairs: Counter,
    pub(super) fec_recovered: Counter,
    pub(super) fec_lost: Counter,
    pub(super) fec_discarded: Counter,
    pub(super) fec_rate_limited: Counter,
    pub(super) fec_reordered: Counter,
    pub(super) fec_invalid: Counter,
    pub(super) fec_feedback_sent: Counter,
    pub(super) fec_feedback_retries: Counter,
}

impl LinkCounters {
    pub(super) fn record_pmtu_failure(&self, reason: PmtuFailureReason) {
        match reason {
            PmtuFailureReason::LocalOversize => &self.pmtu_local_oversize,
            PmtuFailureReason::QueuePressure => &self.pmtu_queue_pressure,
            PmtuFailureReason::AckTimeout => &self.pmtu_ack_timeouts,
            PmtuFailureReason::PeerTeardown => &self.pmtu_peer_teardowns,
            PmtuFailureReason::Protocol => &self.pmtu_protocol_errors,
        }
        .inc();
    }

    pub(super) fn record_fec_delivery(&self, delivery: &Delivery) {
        if delivery.discarded {
            self.fec_discarded.inc();
        }
        self.fec_lost.add(delivery.lost.len() as u64);
        for frame in &delivery.frames {
            match frame.origin {
                DeliveryOrigin::Source => self.fec_rx_sources.inc(),
                DeliveryOrigin::Recovered => self.fec_recovered.inc(),
            }
        }
    }

    /// The counter part of [`LinkMetrics`]; carrier and FEC state fill the
    /// remaining fields.
    pub(super) fn snapshot(&self) -> LinkMetrics {
        LinkMetrics {
            tx_datagrams: self.tx_datagrams.get(),
            tx_bytes: self.tx_bytes.get(),
            rx_datagrams: self.rx_datagrams.get(),
            rx_bytes: self.rx_bytes.get(),
            datagram_queue_drops: self.tx_queue_drops.get(),
            datagram_wire_oversize: self.datagram_wire_oversize.get(),
            stream_admission_rejections: self.stream_admission_rejections.get(),
            datagram_admission_rejections: self.datagram_admission_rejections.get(),
            forward_queue_drops: self.forward_queue_drops.get(),
            datagram_send_errors: self.tx_errors.get(),
            pmtu_local_oversize: self.pmtu_local_oversize.get(),
            pmtu_queue_pressure: self.pmtu_queue_pressure.get(),
            pmtu_ack_timeouts: self.pmtu_ack_timeouts.get(),
            pmtu_peer_teardowns: self.pmtu_peer_teardowns.get(),
            pmtu_protocol_errors: self.pmtu_protocol_errors.get(),
            fec_tx_repairs: self.fec_tx_repairs.get(),
            fec_rx_sources: self.fec_rx_sources.get(),
            fec_rx_repairs: self.fec_rx_repairs.get(),
            fec_recovered: self.fec_recovered.get(),
            fec_lost: self.fec_lost.get(),
            fec_discarded: self.fec_discarded.get(),
            fec_rate_limited: self.fec_rate_limited.get(),
            fec_reordered: self.fec_reordered.get(),
            fec_invalid: self.fec_invalid.get(),
            fec_feedback_sent: self.fec_feedback_sent.get(),
            fec_feedback_retries: self.fec_feedback_retries.get(),
            ..LinkMetrics::default()
        }
    }
}
