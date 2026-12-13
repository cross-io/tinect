//! Runtime-only daemon subsystems.
//!
//! `application::up` is the composition root: it assembles the [`runtime`]
//! state and starts the long-lived workers defined in the sibling modules.

pub(crate) mod application;
pub(crate) mod circuit_reconciler;
pub(crate) mod circuit_resolution;
pub(crate) mod control_handler;
pub(crate) mod link_helpers;
pub(crate) mod link_lifecycle;
pub(crate) mod network_lifecycle;
pub(crate) mod path_resolution;
pub(crate) mod physical_dispatch;
mod route_refresh;
pub(crate) mod route_snapshot;
pub(crate) mod runtime;
mod status_refresh;
pub(crate) mod support;
mod topology_advertisements;
pub(crate) mod topology_sync;

pub(super) use status_refresh::start_status_refresh;
pub(super) use topology_advertisements::start_topology_advertisements;
