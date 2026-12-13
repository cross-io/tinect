//! Circuit reconciliation context: one assembled view over runtime state.
use super::*;
#[derive(Clone)]
pub(crate) struct CircuitReconcileContext {
    pub(crate) config: Arc<Config>,
    pub(crate) links: LinkRegistry,
    pub(crate) topology: SharedTopology,
    pub(crate) state: SharedDaemonState,
    pub(crate) circuits: CircuitRuntime,
    pub(crate) supervisor: DaemonSupervisor,
    pub(crate) source_key: Arc<ed25519_dalek::SigningKey>,
    pub(crate) directory: Arc<NodeDirectory>,
}

impl CircuitReconcileContext {
    pub(crate) fn new(
        runtime: &Runtime,
        key: Arc<ed25519_dalek::SigningKey>,
        directory: Arc<NodeDirectory>,
        supervisor: DaemonSupervisor,
    ) -> Self {
        Self {
            config: runtime.config.clone(),
            links: runtime.links.clone(),
            topology: runtime.topology.clone(),
            state: runtime.state.clone(),
            circuits: runtime.circuits.clone(),
            supervisor,
            source_key: key,
            directory,
        }
    }

    pub(crate) fn resolution_view(&self) -> ResolutionView<'_> {
        ResolutionView {
            config: &self.config,
            directory: &self.directory,
            links: &self.links,
            topology: &self.topology,
        }
    }
}
