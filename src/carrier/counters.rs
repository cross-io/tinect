//! Link counters exported through daemon status.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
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
