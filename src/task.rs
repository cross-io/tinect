//! Task ownership primitives shared by long-lived services.
//!
//! `DaemonSupervisor` owns top-level daemon work; `TaskGroup` owns the sibling
//! subtasks of a single service. Both only spawn, cancel, and join Tokio tasks,
//! so lower layers such as the dataplane can use them without depending on the
//! daemon composition root.
use parking_lot::Mutex;
use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

mod group;
pub use group::TaskGroup;

/// Owns daemon background work. Every long-lived task observes the same
/// cancellation token, so startup rollback and normal shutdown have one
/// deterministic stopping path.
#[derive(Clone, Default)]
pub struct DaemonSupervisor {
    inner: Arc<SupervisorInner>,
}

struct SupervisorInner {
    cancellation: CancellationToken,
    tasks: Mutex<JoinSet<()>>,
    active: Arc<AtomicUsize>,
    failures: AtomicUsize,
    shutting_down: AtomicBool,
}

struct ActiveTaskGuard(Arc<AtomicUsize>);

impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

// A worker normally observes the shared token itself, which lets it finish
// owned child-task cleanup.  This short grace period is a backstop for a
// blocked or legacy worker: allowing it to consume the whole configured
// shutdown deadline would delay every daemon shutdown and network cleanup.
const CANCELLATION_CLEANUP_GRACE: Duration = Duration::from_millis(250);

impl Default for SupervisorInner {
    fn default() -> Self {
        Self {
            cancellation: CancellationToken::new(),
            tasks: Mutex::new(JoinSet::new()),
            active: Arc::new(AtomicUsize::new(0)),
            failures: AtomicUsize::new(0),
            shutting_down: AtomicBool::new(false),
        }
    }
}

impl DaemonSupervisor {
    pub fn token(&self) -> CancellationToken {
        self.inner.cancellation.clone()
    }

    pub fn task_count(&self) -> usize {
        self.inner.active.load(Ordering::Relaxed)
    }

    pub fn is_shutting_down(&self) -> bool {
        self.inner.shutting_down.load(Ordering::Acquire)
    }

    /// Registers a task that owns no cleanup. It stops at its next await
    /// point once the daemon is cancelled instead of waiting out the cleanup
    /// grace that [`Self::spawn_background`] gives a cooperative worker.
    pub fn spawn_until_cancelled<F>(&self, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let cancellation = self.token();
        self.spawn_background(async move {
            cancellation.run_until_cancelled(task).await;
        });
    }

    /// Registers a cooperative task that observes [`Self::token`] itself to
    /// finish its cleanup. One that misses the token is stopped after a short
    /// cleanup grace.
    pub fn spawn_background<F>(&self, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if self.is_shutting_down() {
            return;
        }
        let cancellation = self.token();
        let active = self.inner.active.clone();
        let mut tasks = self.inner.tasks.lock();
        while let Some(result) = tasks.try_join_next() {
            if let Err(error) = result {
                self.inner.failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!(%error, "supervised task failed");
            }
        }
        // Recheck under the task registry lock so shutdown cannot complete
        // between the first check and this task's registration.
        if self.is_shutting_down() {
            return;
        }
        self.inner.active.fetch_add(1, Ordering::Relaxed);
        tasks.spawn(async move {
            let _active = ActiveTaskGuard(active);
            tokio::pin!(task);
            tokio::select! {
                // Cancellation is cooperative: give workers that own child
                // task groups a chance to observe the token and join them.
                // Do not let a worker that missed the token consume the full
                // daemon shutdown deadline, though: dropping its future also
                // releases any endpoint or stream it owns.
                _ = cancellation.cancelled() => {
                    if tokio::time::timeout(CANCELLATION_CLEANUP_GRACE, &mut task)
                        .await
                        .is_err()
                    {
                        tracing::warn!("supervised task ignored cancellation and was stopped after cleanup grace");
                    }
                }
                _ = &mut task => {}
            }
        });
    }

    pub async fn shutdown(&self, timeout: Duration) -> Result<(), String> {
        if self.inner.shutting_down.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.inner.cancellation.cancel();
        let mut tasks = {
            let mut registered = self.inner.tasks.lock();
            std::mem::take(&mut *registered)
        };
        let previous_failures = self.inner.failures.load(Ordering::Relaxed);
        let wait = async {
            let mut failures = 0usize;
            while let Some(result) = tasks.join_next().await {
                if let Err(error) = result {
                    failures += 1;
                    tracing::error!(%error, "supervised task failed");
                }
            }
            failures
        };
        match tokio::time::timeout(timeout, wait).await {
            Ok(failures) if previous_failures + failures == 0 => Ok(()),
            Ok(failures) => {
                let failures = previous_failures + failures;
                Err(format!(
                    "{failures} supervised task(s) failed before shutdown"
                ))
            }
            Err(_) => {
                let remaining = tasks.len();
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                Err(format!(
                    "shutdown timed out with {remaining} task(s) still running"
                ))
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn supervisor_cancels_and_joins_registered_tasks() {
        let supervisor = DaemonSupervisor::default();
        supervisor.spawn_until_cancelled(std::future::pending());
        let token = supervisor.token();
        supervisor.spawn_background(async move {
            token.cancelled().await;
        });
        assert_eq!(supervisor.task_count(), 2);
        supervisor
            .shutdown(Duration::from_millis(100))
            .await
            .unwrap();
        assert_eq!(supervisor.task_count(), 0);
        assert!(supervisor.is_shutting_down());
        // Shutdown is deliberately idempotent for startup rollback paths.
        supervisor
            .shutdown(Duration::from_millis(100))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn supervisor_rejects_registration_after_shutdown_starts() {
        let supervisor = DaemonSupervisor::default();
        supervisor.spawn_background(async {});
        supervisor
            .shutdown(Duration::from_millis(100))
            .await
            .unwrap();
        // Registration after shutdown is a no-op.
        supervisor.spawn_background(async {});
        assert_eq!(supervisor.task_count(), 0);
    }

    #[tokio::test]
    async fn supervisor_allows_cancelled_tasks_to_finish_cleanup() {
        let supervisor = DaemonSupervisor::default();
        let token = supervisor.token();
        let (cleaned_up, cleanup_finished) = tokio::sync::oneshot::channel();
        supervisor.spawn_background(async move {
            token.cancelled().await;
            tokio::task::yield_now().await;
            let _ = cleaned_up.send(());
        });

        supervisor
            .shutdown(Duration::from_millis(100))
            .await
            .unwrap();
        cleanup_finished.await.unwrap();
    }

    #[tokio::test]
    async fn supervisor_bounds_a_worker_that_does_not_observe_cancellation() {
        let supervisor = DaemonSupervisor::default();
        supervisor.spawn_background(std::future::pending());

        tokio::time::timeout(
            Duration::from_secs(1),
            supervisor.shutdown(Duration::from_secs(1)),
        )
        .await
        .expect("uncooperative worker must not consume the shutdown deadline")
        .unwrap();
        assert_eq!(supervisor.task_count(), 0);
    }

    #[tokio::test]
    async fn supervisor_stops_a_task_without_cleanup_at_cancellation() {
        let supervisor = DaemonSupervisor::default();
        supervisor.spawn_until_cancelled(std::future::pending());

        tokio::time::timeout(
            CANCELLATION_CLEANUP_GRACE / 2,
            supervisor.shutdown(Duration::from_secs(1)),
        )
        .await
        .expect("a task without cleanup must not wait out the cleanup grace")
        .unwrap();
        assert_eq!(supervisor.task_count(), 0);
    }

    #[tokio::test]
    async fn supervisor_reaps_completed_short_tasks_during_runtime() {
        let supervisor = DaemonSupervisor::default();
        for _ in 0..128 {
            supervisor.spawn_background(async {});
            tokio::time::timeout(Duration::from_secs(1), async {
                while supervisor.task_count() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(supervisor.inner.tasks.lock().len() <= 1);
        }
        supervisor.shutdown(Duration::from_secs(1)).await.unwrap();
        assert!(supervisor.inner.tasks.lock().is_empty());
    }

    #[tokio::test]
    async fn supervisor_accounts_for_panicked_tasks_and_reports_the_failure() {
        let supervisor = DaemonSupervisor::default();
        supervisor.spawn_background(async { panic!("worker failed") });
        tokio::time::timeout(Duration::from_secs(1), async {
            while supervisor.task_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let error = supervisor
            .shutdown(Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(error.contains("1 supervised task(s) failed"));
        assert_eq!(supervisor.task_count(), 0);
    }

    #[tokio::test]
    async fn supervisor_retains_failure_status_after_runtime_reaping() {
        let supervisor = DaemonSupervisor::default();
        supervisor.spawn_background(async { panic!("first worker failed") });
        tokio::time::timeout(Duration::from_secs(1), async {
            while supervisor.task_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        supervisor.spawn_background(async {});

        let error = supervisor
            .shutdown(Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(error.contains("1 supervised task(s) failed"));
    }
}
