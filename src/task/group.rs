//! Small owner for a service's sibling tasks.
//!
//! This is intentionally a thin wrapper around `JoinSet`.  It gives a service
//! one cancellation token and one join boundary without introducing an actor,
//! task state machine, or global scheduler.

use std::future::Future;
use tokio::task::{JoinError, JoinSet};
use tokio_util::sync::CancellationToken;

pub struct TaskGroup<T> {
    cancellation: CancellationToken,
    tasks: JoinSet<T>,
}

impl<T: Send + 'static> TaskGroup<T> {
    pub fn new() -> Self {
        Self {
            cancellation: CancellationToken::new(),
            tasks: JoinSet::new(),
        }
    }

    pub fn token(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    pub fn spawn<F>(&mut self, task: F)
    where
        F: Future<Output = T> + Send + 'static,
    {
        self.tasks.spawn(task);
    }

    pub async fn join_next(&mut self) -> Option<Result<T, JoinError>> {
        self.tasks.join_next().await
    }

    pub fn cancel(&self) {
        self.cancellation.cancel();
    }
}
