//! The daemon's registry of authenticated Links.

use crate::{
    carrier::Link,
    identity::NodeId,
    link::{LinkDirectory, LinkRef},
};
use parking_lot::Mutex;
use std::{collections::HashMap, sync::Arc};

/// The current authenticated Link of each peer, keyed by peer name.
///
/// The registry is touched from the accept loop, dialers, control handlers
/// and health/topology tasks. Every critical section is a short map operation
/// without an await point. A synchronous Mutex makes that boundary explicit:
/// accidentally retaining its guard across an await makes a supervised Tokio
/// task non-Send and fails compilation instead of stalling Link registration
/// at runtime.
#[derive(Clone, Default)]
pub struct LinkRegistry(Arc<Mutex<HashMap<String, Arc<Link>>>>);

impl LinkRegistry {
    /// Make `link` the current Link of its peer.
    ///
    /// A newly authenticated Link always supersedes the registered instance.
    /// This is deliberate: after a peer crash its old QUIC connection can
    /// remain idle until its timeout, and retaining it would reject the
    /// peer's recovery connection. The displaced Link is closed after the
    /// lock is released; its instance-scoped cleanup cannot affect the
    /// replacement.
    pub fn insert(&self, link: Arc<Link>) {
        let superseded = self.0.lock().insert(link.peer.clone(), link);
        if let Some(superseded) = superseded {
            superseded.close("superseded QUIC link");
        }
    }

    /// Remove `link` if it is still the current Link of its peer and report
    /// whether it was. A reconnect may already have replaced it.
    pub fn remove(&self, link: &Link) -> bool {
        let mut links = self.0.lock();
        let current = is_instance(links.get(&link.peer), link);
        if current {
            links.remove(&link.peer);
        }
        current
    }

    pub fn get(&self, peer: &str) -> Option<Arc<Link>> {
        self.0.lock().get(peer).cloned()
    }

    /// Whether `link` is still the current Link of its peer.
    pub fn is_current(&self, link: &Link) -> bool {
        is_instance(self.0.lock().get(&link.peer), link)
    }

    pub fn by_instance(&self, instance: u64) -> Option<Arc<Link>> {
        self.find(|link| link.instance() == instance)
    }

    pub fn snapshot(&self) -> Vec<Arc<Link>> {
        self.0.lock().values().cloned().collect()
    }

    fn find(&self, predicate: impl Fn(&Link) -> bool) -> Option<Arc<Link>> {
        self.0.lock().values().find(|link| predicate(link)).cloned()
    }
}

fn is_instance(current: Option<&Arc<Link>>, link: &Link) -> bool {
    current.is_some_and(|current| current.instance() == link.instance())
}

impl LinkDirectory for LinkRegistry {
    fn by_peer(&self, peer_identity: NodeId) -> Option<LinkRef> {
        self.find(|link| link.peer_identity == peer_identity)
            .map(|link| link as LinkRef)
    }

    fn by_instance(&self, instance: u64) -> Option<LinkRef> {
        LinkRegistry::by_instance(self, instance).map(|link| link as LinkRef)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{LinkPairSpec, link_pair};

    #[tokio::test]
    async fn insert_supersedes_and_remove_ignores_a_replaced_instance() {
        let registry = LinkRegistry::default();
        let first = link_pair().await;
        let second = LinkPairSpec {
            client_key: first.client_key.clone(),
            ..Default::default()
        }
        .connect()
        .await;
        registry.insert(first.server_link.clone());
        registry.insert(second.server_link.clone());

        assert!(first.server_link.close_reason().is_some());
        assert!(!registry.is_current(&first.server_link));
        assert!(!registry.remove(&first.server_link));
        assert!(registry.is_current(&second.server_link));
        assert_eq!(
            registry
                .by_instance(second.server_link.instance())
                .map(|link| link.instance()),
            Some(second.server_link.instance())
        );
        assert!(registry.remove(&second.server_link));
        assert!(registry.get("client").is_none());
        assert!(registry.snapshot().is_empty());
    }
}
