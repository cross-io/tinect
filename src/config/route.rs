//! Route selectors and the peer routes and path overrides that use them.

use crate::route_sets::SetId;
use ipnet::IpNet;
use std::fmt;

/// A route selector as written in the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SelectorSource {
    IpCidr(IpNet),
    Domain(String),
    SiteSet(String),
}

/// Renders the `key:value` form used in status output and error messages.
impl fmt::Display for SelectorSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IpCidr(prefix) => write!(f, "ip_cidr:{prefix}"),
            Self::Domain(domain) => write!(f, "domain:{domain}"),
            Self::SiteSet(path) => write!(f, "site_set:{path}"),
        }
    }
}

/// A selector resolved at load to its canonical route set. Selectors whose
/// contents normalize identically share one [`SetId`], so routes and
/// overrides match by `set` however they were written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSelector {
    pub source: SelectorSource,
    pub set: SetId,
}

/// A route candidate declared under a peer or under `direct`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRoute {
    pub selector: RouteSelector,
    pub priority: u32,
    /// When true, the route's IP CIDR is also bound to this peer identity for
    /// conditional source-address authorization.
    pub bind: bool,
}

impl PeerRoute {
    /// The prefix this route binds to its peer identity, if any.
    pub fn bound_prefix(&self) -> Option<IpNet> {
        match (self.bind, &self.selector.source) {
            (true, SelectorSource::IpCidr(prefix)) => Some(*prefix),
            _ => None,
        }
    }

    /// This route's priority under the overrides of the path carrying its
    /// circuit: the first override that applies decides it, and `None`
    /// disables the route.
    pub fn priority_under(&self, overrides: &[RouteOverride]) -> Option<u32> {
        overrides
            .iter()
            .find(|route| route.applies_to(self))
            .map_or(Some(self.priority), |route| {
                route.priority_for(self.priority)
            })
    }
}

/// How an override changes the priority of the routes it applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverridePriority {
    Absolute(u32),
    Delta(i64),
}

/// A route override local to one manual path. It takes effect only while that
/// path carries the destination's circuit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteOverride {
    /// Sets the priority of the destination's routes with this selector, or
    /// adds the selector as a new candidate. Priority 0 disables it.
    Selector {
        selector: RouteSelector,
        priority: u32,
    },
    /// Changes the priority of every route the destination declares.
    Wildcard(OverridePriority),
}

impl RouteOverride {
    pub fn selector(&self) -> Option<&RouteSelector> {
        match self {
            Self::Selector { selector, .. } => Some(selector),
            Self::Wildcard(_) => None,
        }
    }

    pub fn applies_to(&self, route: &PeerRoute) -> bool {
        self.selector()
            .is_none_or(|selector| selector.set == route.selector.set)
    }

    /// The priority of a route with priority `base` under this override;
    /// `None` disables the route.
    pub fn priority_for(&self, base: u32) -> Option<u32> {
        let change = match self {
            Self::Selector { priority, .. } => OverridePriority::Absolute(*priority),
            Self::Wildcard(change) => *change,
        };
        match change {
            OverridePriority::Absolute(priority) => (priority > 0).then_some(priority),
            OverridePriority::Delta(delta) => {
                let adjusted = i128::from(base) + i128::from(delta);
                (adjusted > 0).then_some(adjusted.min(i128::from(u32::MAX)) as u32)
            }
        }
    }

    /// The selector and priority this override adds as a new candidate when
    /// none of `routes` already declares it.
    pub fn added_candidate(&self, routes: &[PeerRoute]) -> Option<(&RouteSelector, u32)> {
        match self {
            Self::Selector { selector, priority }
                if *priority > 0 && !routes.iter().any(|route| self.applies_to(route)) =>
            {
                Some((selector, *priority))
            }
            _ => None,
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{OverridePriority, PeerRoute, RouteOverride, RouteSelector, SelectorSource};
    use crate::route_sets::SetId;

    fn selector(prefix: &str, set: SetId) -> RouteSelector {
        RouteSelector {
            source: SelectorSource::IpCidr(prefix.parse().unwrap()),
            set,
        }
    }

    #[test]
    fn overrides_match_routes_by_resolved_set() {
        let route = PeerRoute {
            selector: selector("192.0.2.0/24", 42),
            priority: 100,
            bind: false,
        };
        let same_set = RouteOverride::Selector {
            selector: selector("10.0.0.0/8", 42),
            priority: 50,
        };
        assert!(same_set.applies_to(&route));
        assert!(
            same_set
                .added_candidate(std::slice::from_ref(&route))
                .is_none()
        );
        assert_eq!(route.priority_under(&[same_set]), Some(50));

        let other_set = RouteOverride::Selector {
            selector: selector("192.0.2.0/24", 43),
            priority: 50,
        };
        assert!(!other_set.applies_to(&route));
        assert_eq!(
            route.priority_under(std::slice::from_ref(&other_set)),
            Some(100)
        );
        assert_eq!(
            other_set
                .added_candidate(std::slice::from_ref(&route))
                .map(|(selector, priority)| (selector.set, priority)),
            Some((43, 50))
        );

        let wildcard = RouteOverride::Wildcard(OverridePriority::Delta(-100));
        assert!(wildcard.applies_to(&route));
        assert!(wildcard.added_candidate(&[]).is_none());
        assert_eq!(route.priority_under(&[wildcard]), None);
        assert_eq!(
            RouteOverride::Wildcard(OverridePriority::Delta(i64::MAX)).priority_for(1),
            Some(u32::MAX)
        );
    }
}
