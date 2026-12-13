#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

//! Tinect, a static, policy-driven layer-3 overlay network.
//!
//! The library owns the whole program; [`cli`] is its only public entry
//! point. Network device manipulation (`platform`) is deliberately separate
//! from the deterministic, testable policy and control-plane decisions.
mod carrier;
mod circuit;
pub mod cli;
mod config;
mod control;
mod crypto;
mod daemon;
mod dataplane;
mod dns;
mod fake_ip;
mod fec;
mod identity;
mod link;
mod mtu;
mod observability;
mod packet;
mod physical;
mod platform;
mod policy;
mod priority;
mod reconcile;
mod return_path;
mod route_sets;
mod status;
mod task;
mod timing;
mod topology;
mod wire;

#[cfg(all(test, target_os = "linux"))]
#[path = "privileged_network_tests.rs"]
#[cfg_attr(coverage_nightly, coverage(off))]
mod test_support;
