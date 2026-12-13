//! Per-Link FEC: the sliding-window encoder, decoder, loss estimator,
//! repair admission and report-driven health hysteresis, plus the Link's
//! feedback, recovery-probe and tail-repair workers.

use super::{CarrierError, FORWARD_QUEUE_CAPACITY, Link, LinkWorker, monotonic_millis};
use crate::physical::PhysicalPayload;
use parking_lot::Mutex;
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;

/// Per-Link FEC state behind three locks, none ever held while taking
/// another:
/// - `encoder` is held across a whole source or tail batch, sends included,
///   so symbols leave in sequence order and a failed send is undone before
///   any other symbol is numbered;
/// - `receiver` is taken once per received symbol and per ready-queue access;
/// - `health` serializes report-driven degradation hysteresis.
pub(super) struct FecLink {
    pub(super) enabled: bool,
    pub(super) rate_cap_milli: u16,
    encoder: Mutex<crate::fec::WindowEncoder>,
    receiver: Mutex<FecReceiver>,
    pub(super) feedback_notify: Arc<Notify>,
    pub(super) tail_notify: Arc<Notify>,
    pub(super) recovery_notify: Arc<Notify>,
    pub(super) feedback_started: AtomicBool,
    pub(super) tail_started: AtomicBool,
    pub(super) recovery_started: AtomicBool,
    pub(super) tail_pending: AtomicBool,
    pub(super) tail_generation: AtomicU64,
    pub(super) last_source_millis: AtomicU64,
    pub(super) last_report_id: AtomicU64,
    pub(super) health: Mutex<FecHealthState>,
    pub(super) data_degraded: AtomicBool,
    #[cfg(test)]
    pub(super) tail_idle_for_test: AtomicBool,
}

pub(super) const FEC_FEEDBACK_RETRY_INITIAL: Duration = Duration::from_millis(50);
pub(super) const FEC_FEEDBACK_RETRY_MAX: Duration = Duration::from_secs(2);
pub(super) const FEC_TAIL_IDLE_DELAY: Duration = Duration::from_millis(50);
pub(super) const FEC_TAIL_RETRY_INITIAL: Duration = Duration::from_millis(50);
pub(super) const FEC_TAIL_RETRY_MAX: Duration = Duration::from_secs(2);
pub(super) const FEC_RECOVERY_PROBE_INTERVAL: Duration = Duration::from_secs(1);
// One report needs 128 decided samples; leave room for the decoder's reorder
// tolerance so a single batch can produce feedback after a loss burst.
pub(super) const FEC_RECOVERY_PROBE_BATCH_SIZE: usize = 128 + 8;
pub(super) const FEC_READY_CAPACITY: usize = FORWARD_QUEUE_CAPACITY;
pub(super) const FEC_DEGRADE_AFTER_SATURATED_REPORTS: u8 = 3;
pub(super) const FEC_RECOVER_AFTER_VALID_REPORTS: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FecReportHealth {
    Unchanged,
    Degraded,
    Recovered,
}

#[derive(Debug, Default)]
pub(super) struct FecHealthState {
    pub(super) saturated_reports: u8,
    pub(super) valid_reports_after_degradation: u8,
    pub(super) degraded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RepairAdmission {
    pub(super) rate_cap_milli: u16,
    pub(super) highest_source_exclusive: Option<u32>,
    pub(super) credit_milli: u64,
}

impl RepairAdmission {
    pub(super) fn new(rate_cap_milli: u16) -> Self {
        Self {
            rate_cap_milli,
            highest_source_exclusive: None,
            credit_milli: 0,
        }
    }

    pub(super) fn advance_to(&mut self, source_exclusive: u32) {
        let Some(highest) = self.highest_source_exclusive else {
            self.highest_source_exclusive = Some(source_exclusive);
            self.credit_milli = (u64::from(source_exclusive) * u64::from(self.rate_cap_milli))
                .min(crate::fec::MAX_REPAIR_CREDIT_MILLI);
            return;
        };
        let distance = source_exclusive.wrapping_sub(highest);
        if distance == 0 || distance >= 0x8000_0000 {
            return;
        }
        self.highest_source_exclusive = Some(source_exclusive);
        self.credit_milli = self
            .credit_milli
            .saturating_add(u64::from(distance) * u64::from(self.rate_cap_milli))
            .min(crate::fec::MAX_REPAIR_CREDIT_MILLI);
    }

    pub(super) fn observe_source(&mut self, esi: u32) {
        self.advance_to(esi.wrapping_add(1));
    }

    pub(super) fn admit_repair(&mut self, end_esi: u32) -> bool {
        self.advance_to(end_esi.wrapping_add(1));
        if self.credit_milli < 1_000 {
            return false;
        }
        self.credit_milli -= 1_000;
        true
    }
}

struct FecReceiver {
    decoder: crate::fec::WindowDecoder,
    estimator: crate::fec::LossEstimator,
    admission: RepairAdmission,
    /// Delivered frames waiting for the Link's sole physical receiver.
    ready: VecDeque<Vec<u8>>,
}

#[derive(Debug)]
pub(super) enum RepairReceive {
    Accepted(crate::fec::Delivery),
    Discarded,
    RateLimited,
}

impl FecLink {
    pub(super) fn new(rate_milli: u16) -> Self {
        Self {
            enabled: rate_milli != 0,
            rate_cap_milli: rate_milli.min(crate::fec::MAX_RATE_MILLI),
            encoder: Mutex::new(crate::fec::WindowEncoder::new(rate_milli)),
            receiver: Mutex::new(FecReceiver {
                decoder: crate::fec::WindowDecoder::new(),
                estimator: crate::fec::LossEstimator::default(),
                admission: RepairAdmission::new(rate_milli),
                ready: VecDeque::new(),
            }),
            feedback_notify: Arc::new(Notify::new()),
            tail_notify: Arc::new(Notify::new()),
            recovery_notify: Arc::new(Notify::new()),
            feedback_started: AtomicBool::new(false),
            tail_started: AtomicBool::new(false),
            recovery_started: AtomicBool::new(false),
            tail_pending: AtomicBool::new(false),
            tail_generation: AtomicU64::new(0),
            last_source_millis: AtomicU64::new(monotonic_millis()),
            last_report_id: AtomicU64::new(0),
            health: Mutex::new(FecHealthState::default()),
            data_degraded: AtomicBool::new(false),
            #[cfg(test)]
            tail_idle_for_test: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub(super) fn force_tail_idle_for_test(&self) {
        self.tail_idle_for_test.store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub(super) fn push_source(
        &self,
        frame: &[u8],
    ) -> Result<(crate::fec::SourceSymbol, Vec<crate::fec::RepairSymbol>), crate::fec::FecError>
    {
        self.encoder.lock().push(frame)
    }

    pub(super) fn send_source_batch(
        &self,
        frame: &[u8],
        send_source: impl FnOnce(crate::fec::SourceSymbol) -> Result<(), CarrierError>,
        mut send_repair: impl FnMut(crate::fec::RepairSymbol) -> Result<(), CarrierError>,
    ) -> Result<(), CarrierError> {
        let mut encoder = self.encoder.lock();
        let (source, prepared) = encoder
            .prepare(frame)
            .map_err(|error| CarrierError::Protocol(format!("FEC source: {error:?}")))?;
        let source_transmission_sequence = source.transmission_sequence;
        send_source(source)?;
        let repairs = encoder.commit(prepared);
        self.last_source_millis
            .store(monotonic_millis(), Ordering::Release);
        self.tail_generation.fetch_add(1, Ordering::Release);
        self.tail_pending.store(true, Ordering::Release);
        self.tail_notify.notify_one();
        let total_repairs = repairs.len();
        let mut sent_repairs = 0;
        for repair in repairs {
            match send_repair(repair) {
                Ok(()) => sent_repairs += 1,
                Err(error) => {
                    encoder.rollback_unsent_repairs(
                        source_transmission_sequence,
                        sent_repairs,
                        total_repairs,
                    );
                    if error.is_local_datagram_rejection() {
                        return Ok(());
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    pub(super) fn send_tail_batch(
        &self,
        mut send_repair: impl FnMut(crate::fec::RepairSymbol) -> Result<(), CarrierError>,
    ) -> Result<(), CarrierError> {
        let mut encoder = self.encoder.lock();
        if !self.tail_idle() {
            return Ok(());
        }
        let repairs = encoder.flush_tail();
        let Some(first_repair_sequence) =
            repairs.first().map(|repair| repair.transmission_sequence)
        else {
            encoder.finish_tail();
            self.tail_pending.store(false, Ordering::Release);
            return Ok(());
        };
        let total_repairs = repairs.len();
        let mut sent_repairs = 0;
        for repair in repairs {
            match send_repair(repair) {
                Ok(()) => sent_repairs += 1,
                Err(error) => {
                    let unsent_repairs = total_repairs.saturating_sub(sent_repairs);
                    encoder.truncate_transmission_sequence(
                        first_repair_sequence.wrapping_add(sent_repairs as u32),
                    );
                    encoder.restore_tail_repairs(unsent_repairs);
                    self.tail_pending.store(true, Ordering::Release);
                    // Local backpressure keeps the burst open; the tail worker
                    // retries the restored budget with bounded backoff.
                    if error.is_local_datagram_rejection() {
                        return Ok(());
                    }
                    return Err(error);
                }
            }
        }
        encoder.finish_tail();
        self.tail_pending.store(false, Ordering::Release);
        Ok(())
    }

    pub(super) fn tail_due(&self) -> bool {
        self.tail_pending.load(Ordering::Acquire) && self.tail_idle()
    }

    pub(super) fn tail_idle(&self) -> bool {
        #[cfg(test)]
        if self.tail_idle_for_test.load(Ordering::Acquire) {
            return true;
        }
        monotonic_millis().saturating_sub(self.last_source_millis.load(Ordering::Acquire))
            >= FEC_TAIL_IDLE_DELAY.as_millis() as u64
    }

    pub(super) fn receive_source(
        &self,
        transmission_sequence: u32,
        esi: u32,
        frame: &[u8],
    ) -> Result<crate::fec::Delivery, crate::fec::FecError> {
        let mut receiver = self.receiver.lock();
        let delivery = receiver.decoder.source(esi, frame)?;
        receiver.estimator.observe(transmission_sequence);
        receiver.admission.observe_source(esi);
        self.feedback_notify.notify_one();
        Ok(delivery)
    }

    pub(super) fn receive_repair(
        &self,
        transmission_sequence: u32,
        rid: u32,
        first_esi: u32,
        symbol_count: u16,
        vector: &[u8],
    ) -> Result<RepairReceive, crate::fec::FecError> {
        let count = usize::from(symbol_count);
        if count == 0 || count > crate::fec::MAX_REPAIR_WINDOW {
            return Err(crate::fec::FecError::InvalidRepairCount);
        }
        if vector.is_empty() || vector.len() > crate::fec::MAX_SYMBOL_BYTES {
            return Err(crate::fec::FecError::RepairVectorTooLarge);
        }
        let end_esi = first_esi.wrapping_add(u32::from(symbol_count).saturating_sub(1));
        let mut receiver = self.receiver.lock();
        let receiver = &mut *receiver;
        if !receiver
            .decoder
            .repair_window_admissible(first_esi, symbol_count)?
        {
            receiver.estimator.observe(transmission_sequence);
            self.feedback_notify.notify_one();
            return Ok(RepairReceive::Discarded);
        }
        let mut admission = receiver.admission.clone();
        if !admission.admit_repair(end_esi) {
            receiver.estimator.observe(transmission_sequence);
            self.feedback_notify.notify_one();
            return Ok(RepairReceive::RateLimited);
        }
        let delivery = receiver
            .decoder
            .repair(rid, first_esi, symbol_count, vector)?;
        if !delivery.discarded {
            receiver.admission = admission;
        }
        receiver.estimator.observe(transmission_sequence);
        self.feedback_notify.notify_one();
        Ok(RepairReceive::Accepted(delivery))
    }

    pub(super) fn reordered(&self) -> u64 {
        self.receiver.lock().estimator.reordered()
    }

    /// Queue delivered frames for the physical receiver and return how many
    /// the bound dropped.
    pub(super) fn push_ready(&self, frames: impl IntoIterator<Item = Vec<u8>>) -> usize {
        enqueue_bounded_fec_frames(&mut self.receiver.lock().ready, frames)
    }

    pub(super) fn pop_ready(&self) -> Option<Vec<u8>> {
        self.receiver.lock().ready.pop_front()
    }

    pub(super) fn repair_rate_milli(&self) -> u16 {
        self.encoder.lock().rate_milli()
    }

    pub(super) fn loss_metrics(&self) -> (u64, u64) {
        self.receiver
            .lock()
            .estimator
            .latest_report()
            .map(|report| (u64::from(report.loss_ppm), u64::from(report.samples)))
            .unwrap_or_default()
    }

    pub(super) fn take_report(&self) -> Option<crate::fec::FecReport> {
        self.receiver.lock().estimator.take_report()
    }

    pub(super) fn requeue_report(&self, report: crate::fec::FecReport) {
        self.receiver.lock().estimator.requeue_report(report);
    }

    pub(super) fn feedback_notified(&self) -> &Notify {
        &self.feedback_notify
    }

    pub(super) fn tail_notified(&self) -> &Notify {
        &self.tail_notify
    }

    pub(super) fn recovery_notified(&self) -> &Notify {
        &self.recovery_notify
    }

    pub(super) fn apply_report(&self, report: crate::fec::FecReport) -> FecReportHealth {
        if report.report_id <= self.last_report_id.load(Ordering::Acquire) {
            return FecReportHealth::Unchanged;
        }
        self.last_report_id
            .store(report.report_id, Ordering::Release);
        let health = self.observe_report_health(report);
        let Some(target) =
            crate::fec::window_rate_milli(crate::fec::WINDOW_CAPACITY, report, self.rate_cap_milli)
        else {
            return health;
        };
        let mut encoder = self.encoder.lock();
        let rate = crate::fec::slew_rate_milli(encoder.rate_milli(), target, self.rate_cap_milli);
        encoder.set_rate_milli(rate);
        health
    }

    pub(super) fn observe_report_health(&self, report: crate::fec::FecReport) -> FecReportHealth {
        let mut state = self.health.lock();
        let transition = if crate::fec::report_is_saturated_loss(report) {
            state.saturated_reports = state
                .saturated_reports
                .saturating_add(1)
                .min(FEC_DEGRADE_AFTER_SATURATED_REPORTS);
            state.valid_reports_after_degradation = 0;
            if !state.degraded && state.saturated_reports >= FEC_DEGRADE_AFTER_SATURATED_REPORTS {
                state.degraded = true;
                FecReportHealth::Degraded
            } else {
                FecReportHealth::Unchanged
            }
        } else if crate::fec::report_is_valid(report) {
            state.saturated_reports = 0;
            if state.degraded {
                state.valid_reports_after_degradation = state
                    .valid_reports_after_degradation
                    .saturating_add(1)
                    .min(FEC_RECOVER_AFTER_VALID_REPORTS);
                if state.valid_reports_after_degradation >= FEC_RECOVER_AFTER_VALID_REPORTS {
                    state.degraded = false;
                    FecReportHealth::Recovered
                } else {
                    FecReportHealth::Unchanged
                }
            } else {
                state.valid_reports_after_degradation = 0;
                FecReportHealth::Unchanged
            }
        } else {
            FecReportHealth::Unchanged
        };
        if !matches!(transition, FecReportHealth::Unchanged) {
            self.data_degraded.store(state.degraded, Ordering::Release);
            self.recovery_notify.notify_one();
        }
        transition
    }

    pub(super) fn is_data_degraded(&self) -> bool {
        self.data_degraded.load(Ordering::Acquire)
    }
}

fn enqueue_bounded_fec_frames(
    queue: &mut VecDeque<Vec<u8>>,
    frames: impl IntoIterator<Item = Vec<u8>>,
) -> usize {
    let mut dropped = 0;
    for frame in frames {
        // Recovery probes are estimator-only traffic.  Filter them before
        // applying the bounded queue policy so a probe burst cannot evict or
        // crowd out a real Forward frame waiting for the single consumer.
        if crate::fec::is_recovery_probe(&frame) {
            continue;
        }
        if queue.len() >= FEC_READY_CAPACITY {
            dropped += 1;
        } else {
            queue.push_back(frame);
        }
    }
    dropped
}

impl Link {
    pub fn fec_enabled(&self) -> bool {
        self.fec.enabled
    }
    pub(super) fn fec_repair_rate_milli(&self) -> u16 {
        self.fec.repair_rate_milli()
    }
    pub(super) fn take_fec_report(&self) -> Option<crate::fec::FecReport> {
        if self.fec.enabled {
            self.fec.take_report()
        } else {
            None
        }
    }
    pub(super) fn requeue_fec_report(&self, report: crate::fec::FecReport) {
        if self.fec.enabled {
            self.fec.requeue_report(report);
        }
    }

    pub(super) fn take_fec_feedback_worker(self: &Arc<Self>) -> Option<LinkWorker> {
        if !self.fec.enabled || self.fec.feedback_started.swap(true, Ordering::AcqRel) {
            return None;
        }
        let weak = Arc::downgrade(self);
        Some(Box::pin(async move {
            let mut retry_delay = FEC_FEEDBACK_RETRY_INITIAL;
            loop {
                let Some(link) = weak.upgrade() else {
                    return;
                };
                if let Some(report) = link.take_fec_report() {
                    let result = tokio::time::timeout(
                        FEC_FEEDBACK_RETRY_MAX,
                        link.send_control(&crate::control::ControlMessage::FecReport(report)),
                    )
                    .await;
                    if matches!(result, Ok(Ok(()))) {
                        link.counters.fec_feedback_sent.inc();
                        retry_delay = FEC_FEEDBACK_RETRY_INITIAL;
                        continue;
                    }
                    link.counters.fec_feedback_retries.inc();
                    link.requeue_fec_report(report);
                    let delay = retry_delay;
                    retry_delay = retry_delay
                        .checked_mul(2)
                        .unwrap_or(FEC_FEEDBACK_RETRY_MAX)
                        .min(FEC_FEEDBACK_RETRY_MAX);
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = link.connection.closed() => return,
                    }
                    continue;
                }
                tokio::select! {
                    _ = link.fec.feedback_notified().notified() => {}
                    _ = link.connection.closed() => return,
                }
            }
        }))
    }

    pub(super) fn take_fec_recovery_worker(self: &Arc<Self>) -> Option<LinkWorker> {
        if !self.fec.enabled || self.fec.recovery_started.swap(true, Ordering::AcqRel) {
            return None;
        }
        let weak = Arc::downgrade(self);
        Some(Box::pin(async move {
            loop {
                let Some(link) = weak.upgrade() else {
                    return;
                };
                if !link.fec.is_data_degraded() {
                    tokio::select! {
                        _ = link.fec.recovery_notified().notified() => {}
                        _ = link.connection.closed() => return,
                    }
                    continue;
                }
                if let Err(error) = link.send_fec_recovery_probe_batch() {
                    if matches!(
                        &error,
                        CarrierError::EndpointClosed | CarrierError::Quinn(_)
                    ) {
                        return;
                    }
                    tracing::debug!(
                        peer_name = %link.peer,
                        peer_identity = %link.peer_identity,
                        error = %error,
                        "FEC recovery probe batch was not fully sent"
                    );
                }
                tokio::select! {
                    _ = tokio::time::sleep(FEC_RECOVERY_PROBE_INTERVAL) => {}
                    _ = link.fec.recovery_notified().notified() => {}
                    _ = link.connection.closed() => return,
                }
            }
        }))
    }

    pub(super) fn take_fec_tail_worker(self: &Arc<Self>) -> Option<LinkWorker> {
        if !self.fec.enabled || self.fec.tail_started.swap(true, Ordering::AcqRel) {
            return None;
        }
        let weak = Arc::downgrade(self);
        Some(Box::pin(async move {
            let mut retry_delay = FEC_TAIL_RETRY_INITIAL;
            loop {
                let Some(link) = weak.upgrade() else {
                    return;
                };
                let notified = link.fec.tail_notified().notified();
                if !link.fec.tail_pending.load(Ordering::Acquire) {
                    tokio::select! {
                        _ = notified => {}
                        _ = link.connection.closed() => return,
                    }
                    continue;
                }

                let generation = link.fec.tail_generation.load(Ordering::Acquire);
                let elapsed = Duration::from_millis(
                    monotonic_millis()
                        .saturating_sub(link.fec.last_source_millis.load(Ordering::Acquire)),
                );
                let remaining = FEC_TAIL_IDLE_DELAY.saturating_sub(elapsed);
                let result = tokio::select! {
                    _ = notified => None,
                    _ = tokio::time::sleep(remaining) => {
                        (link.fec.tail_generation.load(Ordering::Acquire) == generation
                            && link.fec.tail_due())
                            .then(|| link.send_fec_tail())
                    }
                    _ = link.connection.closed() => return,
                };
                if let Some(result) = result {
                    match result {
                        Ok(()) => {
                            if link.fec.tail_pending.load(Ordering::Acquire) {
                                let delay = retry_delay;
                                retry_delay = retry_delay
                                    .checked_mul(2)
                                    .unwrap_or(FEC_TAIL_RETRY_MAX)
                                    .min(FEC_TAIL_RETRY_MAX);
                                tokio::select! {
                                    _ = tokio::time::sleep(delay) => {}
                                    _ = link.fec.tail_notified().notified() => {}
                                    _ = link.connection.closed() => return,
                                }
                            } else {
                                retry_delay = FEC_TAIL_RETRY_INITIAL;
                            }
                        }
                        Err(error) => {
                            tracing::debug!(
                                peer_name = %link.peer,
                                peer_identity = %link.peer_identity,
                                error = %error,
                                "FEC tail repair worker stopped"
                            );
                            return;
                        }
                    }
                }
            }
        }))
    }

    fn send_fec_tail(&self) -> Result<(), CarrierError> {
        self.fec.send_tail_batch(|repair| {
            self.send_physical(PhysicalPayload::FecRepair {
                transmission_sequence: repair.transmission_sequence,
                rid: repair.rid,
                first_esi: repair.first_esi,
                symbol_count: repair.symbol_count,
                vector: repair.vector,
            })
        })
    }

    pub(super) fn send_fec_source_batch(&self, frame: &[u8]) -> Result<(), CarrierError> {
        self.fec.send_source_batch(
            frame,
            |source| {
                self.send_physical(PhysicalPayload::FecSource {
                    transmission_sequence: source.transmission_sequence,
                    esi: source.esi,
                    frame: source.frame,
                })
            },
            |repair| {
                self.send_physical(PhysicalPayload::FecRepair {
                    transmission_sequence: repair.transmission_sequence,
                    rid: repair.rid,
                    first_esi: repair.first_esi,
                    symbol_count: repair.symbol_count,
                    vector: repair.vector,
                })
            },
        )
    }

    fn send_fec_recovery_probe_batch(&self) -> Result<(), CarrierError> {
        let frame = crate::fec::recovery_probe_frame();
        for _ in 0..FEC_RECOVERY_PROBE_BATCH_SIZE {
            self.send_fec_source_batch(&frame)?;
        }
        Ok(())
    }
    pub fn apply_fec_report(&self, report: crate::fec::FecReport) -> FecReportHealth {
        if !self.fec.enabled {
            return FecReportHealth::Unchanged;
        }
        let health = self.fec.apply_report(report);
        if !matches!(health, FecReportHealth::Unchanged) {
            self.refresh_health();
        }
        health
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::tests::{bare_pmtu, bare_quic_link_pair, full_quic_link_pair, join_task};

    type Sent = (Vec<crate::fec::SourceSymbol>, Vec<crate::fec::RepairSymbol>);

    fn send_source(link: &FecLink, frame: &[u8]) -> Sent {
        let (mut sources, mut repairs) = (Vec::new(), Vec::new());
        link.send_source_batch(
            frame,
            |source| {
                sources.push(source);
                Ok(())
            },
            |repair| {
                repairs.push(repair);
                Ok(())
            },
        )
        .unwrap();
        (sources, repairs)
    }

    #[test]
    fn a_failed_source_send_leaves_the_encoder_untouched() {
        let frame = |index: usize| vec![index as u8; crate::crypto::FRAME_OVERHEAD + 32 + index];
        let failed = FecLink::new(1_500);
        let reference = FecLink::new(1_500);
        // Overfill the window so the failed push would also evict its oldest
        // source symbol.
        for index in 0..crate::fec::WINDOW_CAPACITY + 6 {
            assert_eq!(
                send_source(&failed, &frame(index)),
                send_source(&reference, &frame(index))
            );
        }
        assert!(matches!(
            failed.send_source_batch(
                &frame(255),
                |_| Err(CarrierError::AdmissionRejected),
                |_| unreachable!("repairs follow only a sent source"),
            ),
            Err(CarrierError::AdmissionRejected)
        ));
        for index in 0..crate::fec::WINDOW_CAPACITY + 6 {
            assert_eq!(
                send_source(&failed, &frame(index)),
                send_source(&reference, &frame(index))
            );
        }
    }

    #[test]
    fn fec_ready_queue_drops_at_a_fixed_bound() {
        let mut queue = VecDeque::new();
        let dropped = enqueue_bounded_fec_frames(
            &mut queue,
            (0..=FEC_READY_CAPACITY).map(|value| vec![value as u8]),
        );
        assert_eq!(queue.len(), FEC_READY_CAPACITY);
        assert_eq!(dropped, 1);
    }

    #[test]
    fn fec_recovery_probes_do_not_consume_forward_queue_capacity() {
        let mut queue = VecDeque::new();
        let mut frames = (0..FEC_READY_CAPACITY)
            .map(|value| vec![value as u8])
            .collect::<Vec<_>>();
        frames.push(crate::fec::recovery_probe_frame());
        frames.push(vec![0xff]);

        let dropped = enqueue_bounded_fec_frames(&mut queue, frames);

        assert_eq!(queue.len(), FEC_READY_CAPACITY);
        assert_eq!(dropped, 1);
        assert!(
            queue
                .iter()
                .all(|frame| !crate::fec::is_recovery_probe(frame))
        );
    }

    #[test]
    fn fec_link_recovers_a_dropped_source_and_ignores_stale_feedback() {
        let sender = FecLink::new(1_000);
        let receiver = FecLink::new(1_000);
        let frames = [
            vec![1; crate::crypto::FRAME_OVERHEAD + 3],
            vec![2; crate::crypto::FRAME_OVERHEAD + 7],
            vec![3; crate::crypto::FRAME_OVERHEAD + 5],
        ];
        let mut generated = Vec::new();
        for frame in &frames {
            generated.push(sender.push_source(frame).unwrap());
        }
        let first = receiver
            .receive_source(
                generated[0].0.transmission_sequence,
                generated[0].0.esi,
                &generated[0].0.frame,
            )
            .unwrap();
        assert_eq!(first.frames[0].frame, frames[0]);
        assert_eq!(first.frames[0].origin, crate::fec::DeliveryOrigin::Source);
        let third = receiver
            .receive_source(
                generated[2].0.transmission_sequence,
                generated[2].0.esi,
                &generated[2].0.frame,
            )
            .unwrap();
        assert_eq!(third.frames[0].frame, frames[2]);
        assert_eq!(third.frames[0].origin, crate::fec::DeliveryOrigin::Source);
        let repair = &generated[2].1[0];
        let recovered = match receiver
            .receive_repair(
                repair.transmission_sequence,
                repair.rid,
                repair.first_esi,
                repair.symbol_count,
                &repair.vector,
            )
            .unwrap()
        {
            RepairReceive::Accepted(delivery) => delivery,
            RepairReceive::Discarded => panic!("valid repair was discarded"),
            RepairReceive::RateLimited => panic!("valid repair was rate limited"),
        };
        assert_eq!(recovered.frames.len(), 1);
        assert_eq!(recovered.frames[0].frame, frames[1]);
        assert_eq!(
            recovered.frames[0].origin,
            crate::fec::DeliveryOrigin::Recovered
        );
        assert_eq!(recovered.frames[0].esi, generated[1].0.esi);
        assert!(
            receiver
                .receive_source(
                    generated[1].0.transmission_sequence,
                    generated[1].0.esi,
                    &generated[1].0.frame,
                )
                .unwrap()
                .frames
                .is_empty()
        );
        let report = crate::fec::FecReport {
            report_id: 1,
            samples: 128,
            loss_ppm: 100_000,
            burst_milli: 1_000,
        };
        assert_eq!(sender.apply_report(report), FecReportHealth::Unchanged);
        assert_eq!(sender.apply_report(report), FecReportHealth::Unchanged);
    }

    #[test]
    fn saturated_fec_reports_degrade_after_a_consecutive_threshold() {
        let sender = FecLink::new(1_000);
        let report = |report_id| crate::fec::FecReport {
            report_id,
            samples: 128,
            loss_ppm: 1_000_000,
            burst_milli: 1_000,
        };
        assert_eq!(sender.apply_report(report(1)), FecReportHealth::Unchanged);
        assert_eq!(sender.apply_report(report(2)), FecReportHealth::Unchanged);
        assert_eq!(sender.apply_report(report(2)), FecReportHealth::Unchanged);
        assert!(!sender.is_data_degraded());
        assert_eq!(sender.apply_report(report(3)), FecReportHealth::Degraded);
        assert_eq!(sender.encoder.lock().rate_milli(), 1_000);
        assert!(sender.is_data_degraded());

        let valid = |report_id| crate::fec::FecReport {
            report_id,
            samples: 128,
            loss_ppm: 100_000,
            burst_milli: 1_000,
        };
        assert_eq!(sender.apply_report(valid(4)), FecReportHealth::Unchanged);
        assert_eq!(sender.apply_report(valid(5)), FecReportHealth::Recovered);
        assert!(!sender.is_data_degraded());
    }

    #[test]
    fn invalid_fec_reports_do_not_advance_health_hysteresis() {
        let sender = FecLink::new(1_000);
        let saturated = |report_id| crate::fec::FecReport {
            report_id,
            samples: 128,
            loss_ppm: 1_000_000,
            burst_milli: 1_000,
        };
        let invalid = |report_id| crate::fec::FecReport {
            report_id,
            samples: 127,
            loss_ppm: 1_000_000,
            burst_milli: 1_000,
        };
        assert_eq!(
            sender.apply_report(saturated(1)),
            FecReportHealth::Unchanged
        );
        assert_eq!(sender.apply_report(invalid(2)), FecReportHealth::Unchanged);
        assert_eq!(
            sender.apply_report(saturated(3)),
            FecReportHealth::Unchanged
        );
        assert!(!sender.is_data_degraded());
        assert_eq!(sender.apply_report(saturated(4)), FecReportHealth::Degraded);
    }

    #[test]
    fn fec_loss_metrics_come_from_the_local_sequence_estimator() {
        let receiver = FecLink::new(1_000);
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];
        for sequence in 0..=200 {
            receiver.receive_source(sequence, sequence, &frame).unwrap();
        }

        let (loss_ppm, samples) = receiver.loss_metrics();
        assert_eq!(loss_ppm, 0);
        assert!(samples >= 128);
    }

    #[test]
    fn fec_source_state_rolls_back_when_source_send_fails() {
        let sender = FecLink::new(1_000);
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];

        let result = sender.send_source_batch(
            &frame,
            |_source| Err(CarrierError::AdmissionRejected),
            |_repair| Ok(()),
        );
        assert!(matches!(result, Err(CarrierError::AdmissionRejected)));

        let (source, repairs) = sender.push_source(&frame).unwrap();
        assert_eq!(source.esi, 0);
        assert_eq!(source.transmission_sequence, 0);
        assert_eq!(repairs[0].rid, 0);
    }

    #[test]
    fn nonfatal_repair_send_failure_does_not_fail_source_batch() {
        let sender = FecLink::new(1_000);
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];

        sender
            .send_source_batch(
                &frame,
                |_source| Ok(()),
                |_repair| Err(CarrierError::WouldBlock),
            )
            .unwrap();

        let (source, _) = sender.push_source(&frame).unwrap();
        assert_eq!(source.esi, 1);
        assert_eq!(source.transmission_sequence, 1);
    }

    #[test]
    fn repeated_repair_capacity_rejection_keeps_sender_credit_bounded() {
        let sender = FecLink::new(crate::fec::MAX_RATE_MILLI);
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];
        let pushes_to_cap =
            (crate::fec::MAX_REPAIR_CREDIT_MILLI / u64::from(crate::fec::MAX_RATE_MILLI)) as usize;

        for _ in 0..=pushes_to_cap {
            sender
                .send_source_batch(
                    &frame,
                    |_source| Ok(()),
                    |_repair| {
                        Err(CarrierError::DatagramTooLarge {
                            size: 1_201,
                            limit: 1_200,
                        })
                    },
                )
                .unwrap();
            assert!(
                sender.encoder.lock().credit_milli_for_test()
                    <= crate::fec::MAX_REPAIR_CREDIT_MILLI
            );
        }

        assert_eq!(
            sender.encoder.lock().credit_milli_for_test(),
            crate::fec::MAX_REPAIR_CREDIT_MILLI
        );
    }

    #[test]
    fn fatal_repair_send_failure_keeps_source_state_committed() {
        let sender = FecLink::new(1_000);
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];

        assert!(matches!(
            sender.send_source_batch(
                &frame,
                |_source| Ok(()),
                |_repair| Err(CarrierError::EndpointClosed),
            ),
            Err(CarrierError::EndpointClosed)
        ));

        let (source, _) = sender.push_source(&frame).unwrap();
        assert_eq!(source.esi, 1);
        assert_eq!(source.transmission_sequence, 1);
    }

    #[tokio::test]
    async fn fec_source_batch_notifies_tail_worker() {
        let sender = FecLink::new(1_500);
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];
        let notified = sender.tail_notified().notified();

        sender
            .send_source_batch(
                &frame,
                |_source| Ok(()),
                |_repair| Err(CarrierError::WouldBlock),
            )
            .unwrap();

        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("FEC tail notification should be delivered");
    }

    #[test]
    fn fec_admission_and_tail_helpers_cover_empty_invalid_and_rate_limited_paths() {
        let mut admission = RepairAdmission::new(1_000);
        admission.advance_to(1);
        let snapshot = admission.clone();
        admission.advance_to(1);
        admission.advance_to(0);
        assert_eq!(admission, snapshot);
        admission.observe_source(0);
        assert!(admission.admit_repair(0));
        assert!(!admission.admit_repair(0));

        let sender = FecLink::new(0);
        assert!(!sender.tail_due());
        sender.force_tail_idle_for_test();
        assert!(!sender.tail_due());
        sender
            .send_tail_batch(|_| Ok(()))
            .expect("an empty tail is a successful no-op");

        assert!(matches!(
            sender.send_source_batch(&[], |_| Ok(()), |_| Ok(())),
            Err(CarrierError::Protocol(_))
        ));
        assert!(matches!(
            sender.receive_repair(1, 1, 0, 0, &[1]),
            Err(crate::fec::FecError::InvalidRepairCount)
        ));
        assert!(matches!(
            sender.receive_repair(1, 1, 0, (crate::fec::MAX_REPAIR_WINDOW + 1) as u16, &[1]),
            Err(crate::fec::FecError::InvalidRepairCount)
        ));
        assert!(matches!(
            sender.receive_repair(1, 1, 0, 1, &[]),
            Err(crate::fec::FecError::RepairVectorTooLarge)
        ));
        assert!(matches!(
            sender.receive_repair(1, 1, 0, 1, &vec![1; crate::fec::MAX_SYMBOL_BYTES + 1]),
            Err(crate::fec::FecError::RepairVectorTooLarge)
        ));
        assert!(matches!(
            sender.receive_repair(1, 1, 0, 1, &[1]),
            Ok(RepairReceive::RateLimited)
        ));
        assert_eq!(sender.reordered(), 0);
        assert!(sender.take_report().is_none());
        sender.requeue_report(crate::fec::FecReport {
            report_id: 1,
            samples: 128,
            loss_ppm: 0,
            burst_milli: 0,
        });
        assert!(sender.take_report().is_some());
        let _ = sender.feedback_notified();
        let _ = sender.recovery_notified();
    }

    #[test]
    fn tail_repairs_are_sent_after_idle_without_sequence_gaps() {
        let sender = FecLink::new(1_500);
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];
        sender
            .send_source_batch(
                &frame,
                |_source| Ok(()),
                |_repair| Err(CarrierError::WouldBlock),
            )
            .unwrap();
        sender.force_tail_idle_for_test();

        let mut sequences = Vec::new();
        sender
            .send_tail_batch(|repair| {
                sequences.push(repair.transmission_sequence);
                Ok(())
            })
            .unwrap();
        assert_eq!(sequences, vec![1]);
        assert!(!sender.tail_due());

        let (source, repairs) = sender.push_source(&frame).unwrap();
        assert_eq!(source.transmission_sequence, 2);
        assert_eq!(repairs[0].transmission_sequence, 3);
        assert_eq!(repairs.len(), 2);
    }

    #[test]
    fn tail_repair_send_failure_retries_unsent_repairs_without_sequence_gaps() {
        let sender = FecLink::new(4_500);
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];
        for _ in 0..3 {
            sender
                .send_source_batch(
                    &frame,
                    |_source| Ok(()),
                    |_repair| Err(CarrierError::WouldBlock),
                )
                .unwrap();
        }
        sender.force_tail_idle_for_test();

        let mut attempts = 0;
        let mut sent = Vec::new();
        sender
            .send_tail_batch(|repair| {
                attempts += 1;
                if attempts == 1 {
                    sent.push(repair.transmission_sequence);
                    Ok(())
                } else {
                    Err(CarrierError::AdmissionRejected)
                }
            })
            .unwrap();
        assert_eq!(sent, vec![3]);
        assert!(sender.tail_pending.load(Ordering::Acquire));

        let mut retried = Vec::new();
        sender
            .send_tail_batch(|repair| {
                retried.push(repair.transmission_sequence);
                Ok(())
            })
            .unwrap();
        assert_eq!(retried, vec![4, 5, 6]);
        assert!(!sender.tail_pending.load(Ordering::Acquire));

        let (source, _) = sender.push_source(&frame).unwrap();
        assert_eq!(source.transmission_sequence, 7);
    }

    #[test]
    fn repair_admission_respects_fractional_rate_and_burst_cap() {
        let mut admission = RepairAdmission::new(750);
        let mut accepted = 0;
        for esi in 0..10_000 {
            admission.observe_source(esi);
            if admission.admit_repair(esi) {
                accepted += 1;
            }
        }
        assert!(accepted <= 7_501, "accepted {accepted} repairs");

        let mut burst = RepairAdmission::new(750);
        for esi in 0..2_000 {
            burst.observe_source(esi);
        }
        let mut burst_accepted = 0;
        for esi in 0..2_000 {
            if burst.admit_repair(esi) {
                burst_accepted += 1;
            }
        }
        assert_eq!(burst_accepted, crate::fec::DECODER_WIDTH);

        let mut disabled = RepairAdmission::new(0);
        disabled.observe_source(0);
        assert!(!disabled.admit_repair(0));
    }

    #[test]
    fn rate_limited_repair_never_enters_decoder() {
        let receiver = FecLink::new(750);
        let before = receiver.receiver.lock().admission.clone();
        assert!(matches!(
            receiver
                .receive_repair(0, 1, 0, 1, &[0; crate::crypto::FRAME_OVERHEAD + 2])
                .unwrap(),
            RepairReceive::RateLimited
        ));
        let after = receiver.receiver.lock().admission.clone();
        assert_eq!(before, after);
        let delivery = receiver
            .receive_source(1, 0, &[1; crate::crypto::FRAME_OVERHEAD + 3])
            .unwrap();
        assert_eq!(delivery.frames.len(), 1);
    }

    #[test]
    fn invalid_repair_window_does_not_consume_admission_credit() {
        let receiver = FecLink::new(1_000);
        receiver
            .receive_source(0, 0, &[1; crate::crypto::FRAME_OVERHEAD + 3])
            .unwrap();
        let before = receiver.receiver.lock().admission.clone();
        assert!(matches!(
            receiver.receive_repair(
                1,
                1,
                (crate::fec::MAX_REPAIR_WINDOW * 4 + 1) as u32,
                1,
                &[0; crate::crypto::FRAME_OVERHEAD + 2],
            ),
            Ok(RepairReceive::Accepted(crate::fec::Delivery {
                discarded: true,
                ..
            }))
        ));
        let after = receiver.receiver.lock().admission.clone();
        assert_eq!(before, after);
    }

    #[test]
    fn expired_repair_is_discarded_without_consuming_admission_credit() {
        let receiver = FecLink::new(1_000);
        receiver
            .receive_source(0, 0, &[1; crate::crypto::FRAME_OVERHEAD + 3])
            .unwrap();
        receiver
            .receive_source(
                1,
                (crate::fec::DECODER_WIDTH + 1) as u32,
                &[2; crate::crypto::FRAME_OVERHEAD + 3],
            )
            .unwrap();
        let before = receiver.receiver.lock().admission.clone();
        assert!(matches!(
            receiver
                .receive_repair(2, 1, 0, 1, &[0; crate::crypto::FRAME_OVERHEAD + 2])
                .unwrap(),
            RepairReceive::Discarded
        ));
        let after = receiver.receiver.lock().admission.clone();
        assert_eq!(before, after);
    }

    #[test]
    fn discarded_repair_does_not_consume_admission_credit() {
        let sender = FecLink::new(1_000);
        let receiver = FecLink::new(1_000);
        let (source, repairs) = sender
            .push_source(&[1; crate::crypto::FRAME_OVERHEAD + 3])
            .unwrap();
        receiver
            .receive_source(source.transmission_sequence, source.esi, &source.frame)
            .unwrap();
        let before = receiver.receiver.lock().admission.clone();
        assert!(matches!(
            receiver
                .receive_repair(
                    repairs[0].transmission_sequence,
                    repairs[0].rid,
                    repairs[0].first_esi,
                    repairs[0].symbol_count,
                    &repairs[0].vector,
                )
                .unwrap(),
            RepairReceive::Accepted(crate::fec::Delivery {
                discarded: true,
                ..
            })
        ));
        let after = receiver.receiver.lock().admission.clone();
        assert_eq!(before, after);
    }

    #[test]
    fn tail_batch_waits_for_idle_and_recovers_from_fatal_errors() {
        let sender = FecLink::new(1_000);
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];
        sender
            .send_source_batch(
                &frame,
                |_source| Ok(()),
                |_repair| Err(CarrierError::WouldBlock),
            )
            .unwrap();

        // The idle delay has not elapsed yet: the tail batch is a no-op and
        // must not touch the pending repairs.
        sender
            .send_tail_batch(|_| -> Result<(), CarrierError> {
                unreachable!("tail must wait for idle")
            })
            .unwrap();
        assert!(sender.tail_pending.load(Ordering::Acquire));

        sender.force_tail_idle_for_test();
        // A fatal (non-local) send failure propagates, but the unsent repairs
        // stay queued so a later flush can still deliver them.
        assert!(matches!(
            sender.send_tail_batch(|_| Err(CarrierError::EndpointClosed)),
            Err(CarrierError::EndpointClosed)
        ));
        assert!(sender.tail_pending.load(Ordering::Acquire));

        let mut retried = Vec::new();
        sender
            .send_tail_batch(|repair| {
                retried.push(repair.transmission_sequence);
                Ok(())
            })
            .unwrap();
        assert_eq!(retried, vec![1]);
        assert!(!sender.tail_pending.load(Ordering::Acquire));
    }

    #[test]
    fn fec_receive_source_rejects_truncated_frames() {
        let receiver = FecLink::new(1_000);
        assert!(matches!(
            receiver.receive_source(0, 0, &[1; crate::crypto::FRAME_OVERHEAD - 1]),
            Err(crate::fec::FecError::FrameTooShort)
        ));
    }

    fn saturated_fec_report(report_id: u64) -> crate::fec::FecReport {
        crate::fec::FecReport {
            report_id,
            samples: 128,
            loss_ppm: 1_000_000,
            burst_milli: 1_000,
        }
    }

    #[tokio::test]
    async fn fec_workers_exit_when_the_link_is_dropped() {
        let (link, accepted) = full_quic_link_pair(1_000).await;
        let feedback = link.take_fec_feedback_worker().unwrap();
        let recovery = link.take_fec_recovery_worker().unwrap();
        let tail = link.take_fec_tail_worker().unwrap();
        // Once the last strong Link reference is gone, every worker's weak
        // upgrade fails and the worker must return instead of leaking.
        drop(accepted);
        drop(link);
        for (worker, label) in [
            (feedback, "feedback"),
            (recovery, "recovery"),
            (tail, "tail"),
        ] {
            tokio::time::timeout(Duration::from_secs(2), worker)
                .await
                .unwrap_or_else(|_| panic!("{label} worker should exit after the Link is dropped"));
        }
    }

    #[tokio::test]
    async fn fec_feedback_worker_retries_when_control_sends_stall() {
        let (link, accepted) = full_quic_link_pair(1_000).await;
        // Hold every S0 writer slot so the report send parks inside the
        // worker's bounded timeout while the connection itself stays up.
        let permits = link
            .stream_writers
            .control
            .acquire_many(8)
            .await
            .expect("S0 writer permits");
        link.requeue_fec_report(crate::fec::FecReport {
            report_id: 1,
            samples: 128,
            loss_ppm: 0,
            burst_milli: 0,
        });
        let worker = tokio::spawn(link.take_fec_feedback_worker().unwrap());
        tokio::time::sleep(Duration::from_millis(2_300)).await;
        // The timed-out send is requeued and retried with backoff; the worker
        // keeps running because the connection is still alive.
        assert!(link.metrics().fec_feedback_retries >= 1);
        assert!(!worker.is_finished());
        drop(permits);
        link.close("test shutdown");
        accepted.close("test shutdown");
        join_task(worker, "FEC feedback worker").await.unwrap();
    }

    #[tokio::test]
    async fn fec_recovery_worker_stops_when_the_carrier_is_torn_down() {
        let (link, accepted) = full_quic_link_pair(1_000).await;
        for report_id in 1..=3 {
            link.apply_fec_report(saturated_fec_report(report_id));
        }
        assert!(link.fec.is_data_degraded());
        let worker = link.take_fec_recovery_worker().unwrap();
        link.close("test shutdown");
        accepted.close("test shutdown");
        // A Quinn teardown error from the recovery probe batch is terminal:
        // the worker must return instead of retrying a dead connection.
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("recovery worker should stop after carrier teardown");
    }

    #[tokio::test]
    async fn fec_recovery_worker_tolerates_local_send_rejections_until_close() {
        let (link, accepted, ..) = bare_quic_link_pair(1_000).await;
        for report_id in 1..=3 {
            link.apply_fec_report(saturated_fec_report(report_id));
        }
        assert!(link.fec.is_data_degraded());
        // Shrink the confirmed budget so every recovery probe batch is
        // rejected locally with DatagramTooLarge before it reaches the socket.
        bare_pmtu(&link).capacity.store(1, Ordering::Relaxed);
        let rejected_before = link.metrics().datagram_wire_oversize;
        let worker = tokio::spawn(link.take_fec_recovery_worker().unwrap());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(link.metrics().datagram_wire_oversize > rejected_before);
        // Local rejections are not terminal: the worker is parked in its
        // probe interval until the Link is closed.
        assert!(!worker.is_finished());
        link.close("test shutdown");
        accepted.close("test shutdown");
        join_task(worker, "FEC recovery worker").await.unwrap();
    }

    #[tokio::test]
    async fn fec_tail_worker_backs_off_while_tail_repairs_stay_pending() {
        let (link, accepted, ..) = bare_quic_link_pair(1_000).await;
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];
        link.fec
            .send_source_batch(
                &frame,
                |_source| Ok(()),
                |_repair| Err(CarrierError::WouldBlock),
            )
            .unwrap();
        assert!(link.fec.tail_pending.load(Ordering::Acquire));
        link.fec.force_tail_idle_for_test();
        // Every tail flush attempt is rejected locally as oversize, so the
        // repairs stay pending and the worker retries with bounded backoff.
        bare_pmtu(&link).capacity.store(1, Ordering::Relaxed);
        let rejected_before = link.metrics().datagram_wire_oversize;
        let worker = tokio::spawn(link.take_fec_tail_worker().unwrap());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(link.metrics().datagram_wire_oversize > rejected_before);
        assert!(link.fec.tail_pending.load(Ordering::Acquire));
        assert!(!worker.is_finished());
        link.close("test shutdown");
        accepted.close("test shutdown");
        join_task(worker, "FEC tail worker").await.unwrap();
    }

    #[tokio::test]
    async fn fec_tail_worker_stops_after_a_fatal_send_error() {
        let (link, accepted) = full_quic_link_pair(1_000).await;
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];
        link.fec
            .send_source_batch(
                &frame,
                |_source| Ok(()),
                |_repair| Err(CarrierError::WouldBlock),
            )
            .unwrap();
        assert!(link.fec.tail_pending.load(Ordering::Acquire));
        link.fec.force_tail_idle_for_test();
        // Exhaust the physical session sequence space: sealing the tail
        // repair then fails with a fatal (non-local) protocol error even
        // though the connection itself stays healthy.
        link.physical.exhaust_send_sequence_for_test();
        let worker = link.take_fec_tail_worker().unwrap();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("tail worker should stop after a fatal send error");
        // The unsent repairs stay queued; only the worker stops.
        assert!(link.fec.tail_pending.load(Ordering::Acquire));
        link.close("test shutdown");
        accepted.close("test shutdown");
    }
}
