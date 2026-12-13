use super::*;

#[derive(Clone)]
pub struct SecureRoute {
    pub prefix: IpNet,
    pub exit: String,
    pub priority: u32,
    /// Outgoing send capability only. Physical receive and Link lifecycle
    /// stay on the concrete carrier Link; see `TunRouter::attach_link`.
    pub link: LinkRef,
    pub circuit_id: CircuitId,
    pub data_key: chacha20poly1305::Key,
    pub healthy: Arc<std::sync::atomic::AtomicBool>,
    pub lease_epoch: u64,
    pub send_gate: Arc<std::sync::atomic::AtomicBool>,
    pub send_budget: Arc<AtomicUsize>,
}

/// Immutable source-side routing state. Route matching and secure bindings
/// are replaced together so a packet can never observe priorities from one
/// snapshot with bindings from another.
pub struct RouteSnapshot {
    /// Shared so a queued packet holds its binding by reference count.
    pub bindings: Vec<Arc<SecureRoute>>,
    pub imports: Vec<RouteImport>,
    prefix_choices: HashMap<IpNet, PrefixRouteChoice>,
    domain_bindings: Vec<DomainSecureRoute>,
    domain_binding_indices: BTreeMap<crate::route_sets::SetId, Vec<usize>>,
    domain_imports: Vec<crate::config::DomainRouteImport>,
    route_sets: Arc<crate::route_sets::RouteSetRegistry>,
    direct_prefix_routes: Vec<(IpNet, u32)>,
    direct_domain_routes: Vec<(crate::route_sets::SetId, u32)>,
}

/// The current route snapshot. The route refresher replaces it whole; packet
/// paths clone it out under a short synchronous read lock, so no lock is
/// held across an await.
#[derive(Clone)]
pub(super) struct SharedRoutes(Arc<parking_lot::RwLock<Arc<RouteSnapshot>>>);

impl SharedRoutes {
    pub(super) fn new(snapshot: RouteSnapshot) -> Self {
        Self(Arc::new(parking_lot::RwLock::new(Arc::new(snapshot))))
    }

    pub(super) fn load(&self) -> Arc<RouteSnapshot> {
        self.0.read().clone()
    }

    pub(super) fn replace(&self, snapshot: RouteSnapshot) {
        let previous = std::mem::replace(&mut *self.0.write(), Arc::new(snapshot));
        // The last reference to a snapshot is released outside the lock.
        drop(previous);
    }
}

#[derive(Clone, Copy)]
pub(super) enum RouteSelection<'a> {
    Secure(&'a Arc<SecureRoute>),
    Direct,
}

pub(super) enum DomainResolutionCandidate {
    Secure {
        binding: Arc<SecureRoute>,
        upstream_dns: Arc<[crate::config::DnsServer]>,
    },
    Direct {
        priority: u32,
    },
}

pub(super) fn direct_beats_secure(direct_priority: u32, secure_priority: u32) -> bool {
    direct_priority > secure_priority
}

impl DomainResolutionCandidate {
    fn priority(&self) -> u32 {
        match self {
            Self::Secure { binding, .. } => binding.priority,
            Self::Direct { priority } => *priority,
        }
    }
}

struct DomainSecureRoute {
    set_id: crate::route_sets::SetId,
    binding: Arc<SecureRoute>,
    upstream_dns: Arc<[crate::config::DnsServer]>,
}

/// A route import with its currently usable bindings resolved by index. This
/// is rebuilt only when a RouteSnapshot changes, keeping source-side packet
/// selection free of binding-index construction on the packet path.
#[derive(Default)]
struct PrefixRouteChoice {
    bindings: Vec<usize>,
    direct_priority: Option<u32>,
}

impl RouteSnapshot {
    pub fn all_bindings(&self) -> impl Iterator<Item = &SecureRoute> {
        self.bindings
            .iter()
            .chain(self.domain_bindings.iter().map(|route| &route.binding))
            .map(Arc::as_ref)
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn has_healthy_domain_binding(&self) -> bool {
        !self.direct_domain_routes.is_empty()
            || self
                .domain_bindings
                .iter()
                .any(|route| route.binding.healthy.load(Ordering::Relaxed))
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn healthy_prefixes(&self) -> impl Iterator<Item = IpNet> + '_ {
        self.bindings
            .iter()
            .filter(|binding| binding.healthy.load(Ordering::Acquire))
            .map(|binding| binding.prefix)
            .chain(self.direct_prefix_routes.iter().map(|(prefix, _)| *prefix))
    }

    pub fn new(bindings: Vec<SecureRoute>, imports: Vec<RouteImport>) -> Self {
        let prefix_choices = {
            let mut binding_indices = HashMap::new();
            for (index, binding) in bindings.iter().enumerate() {
                binding_indices
                    .entry((binding.prefix, binding.exit.as_str()))
                    .or_insert(index);
            }
            let mut choices = HashMap::<IpNet, PrefixRouteChoice>::new();
            for route in &imports {
                let choice = choices.entry(route.prefix).or_default();
                for candidate in &route.candidates {
                    let Some(index) = binding_indices
                        .get(&(route.prefix, candidate.node.as_str()))
                        .copied()
                    else {
                        continue;
                    };
                    if !choice.bindings.contains(&index) {
                        choice.bindings.push(index);
                    }
                }
            }
            choices
        };
        Self {
            bindings: bindings.into_iter().map(Arc::new).collect(),
            imports,
            prefix_choices,
            domain_bindings: Vec::new(),
            domain_binding_indices: BTreeMap::new(),
            domain_imports: Vec::new(),
            route_sets: Default::default(),
            direct_prefix_routes: Vec::new(),
            direct_domain_routes: Vec::new(),
        }
    }

    pub fn new_with_domains(
        bindings: Vec<SecureRoute>,
        imports: Vec<RouteImport>,
        domain_bindings: Vec<(
            crate::route_sets::SetId,
            SecureRoute,
            Arc<[crate::config::DnsServer]>,
        )>,
        domain_imports: Vec<crate::config::DomainRouteImport>,
        route_sets: Arc<crate::route_sets::RouteSetRegistry>,
    ) -> Self {
        let mut snapshot = Self::new(bindings, imports);
        snapshot.domain_bindings = domain_bindings
            .into_iter()
            .map(|(set_id, binding, upstream_dns)| DomainSecureRoute {
                set_id,
                binding: Arc::new(binding),
                upstream_dns,
            })
            .collect();
        for (index, route) in snapshot.domain_bindings.iter().enumerate() {
            snapshot
                .domain_binding_indices
                .entry(route.set_id)
                .or_default()
                .push(index);
        }
        snapshot.domain_imports = domain_imports;
        snapshot.route_sets = route_sets;
        snapshot
    }

    pub fn with_direct_routes(
        mut self,
        prefix_routes: Vec<(IpNet, u32)>,
        domain_routes: Vec<(crate::route_sets::SetId, u32)>,
    ) -> Self {
        for choice in self.prefix_choices.values_mut() {
            choice.direct_priority = None;
        }
        self.prefix_choices
            .retain(|_, choice| !choice.bindings.is_empty());
        self.direct_prefix_routes = prefix_routes;
        self.direct_domain_routes = domain_routes;
        for (prefix, priority) in &self.direct_prefix_routes {
            let choice = self.prefix_choices.entry(*prefix).or_default();
            choice.direct_priority = Some(
                choice
                    .direct_priority
                    .map_or(*priority, |current| current.max(*priority)),
            );
        }
        self
    }

    fn matching_prefix_choice(&self, destination: IpAddr) -> Option<&PrefixRouteChoice> {
        let max_prefix = if destination.is_ipv4() { 32 } else { 128 };
        (0..=max_prefix).rev().find_map(|prefix_len| {
            let prefix = IpNet::new(destination, prefix_len)
                .expect("address-family prefix length is always valid")
                .trunc();
            self.prefix_choices.get(&prefix)
        })
    }

    pub(super) fn select_route(
        &self,
        destination: IpAddr,
        hint: Option<&crate::fake_ip::FakeRouteHint>,
    ) -> Option<RouteSelection<'_>> {
        if let Some(hint) = hint {
            if hint.preferred_route == Some(crate::fake_ip::RoutePreference::Direct) {
                return Some(RouteSelection::Direct);
            }
            let candidates = self.matching_domain_bindings(&hint.domain);
            if let Some(crate::fake_ip::RoutePreference::Exit(preferred)) =
                hint.preferred_route.as_ref()
                && let Some(binding) = candidates
                    .iter()
                    .copied()
                    .find(|route| route.binding.exit == *preferred)
            {
                return Some(RouteSelection::Secure(&binding.binding));
            }
            let secure = candidates.first().map(|route| &route.binding);
            let direct_priority = self.direct_domain_priority(&hint.domain);
            return match (secure, direct_priority) {
                (Some(binding), Some(priority))
                    if direct_beats_secure(priority, binding.priority) =>
                {
                    Some(RouteSelection::Direct)
                }
                (Some(binding), _) => Some(RouteSelection::Secure(binding)),
                (None, Some(_)) => Some(RouteSelection::Direct),
                (None, None) => None,
            };
        }
        let choice = self.matching_prefix_choice(destination)?;
        let mut secure = None;
        for index in &choice.bindings {
            let Some(binding) = self.bindings.get(*index) else {
                continue;
            };
            if !binding.healthy.load(Ordering::Relaxed) {
                continue;
            }
            if secure.is_none_or(|current: &Arc<SecureRoute>| binding.priority >= current.priority)
            {
                secure = Some(binding);
            }
        }
        match (secure, choice.direct_priority) {
            (Some(binding), Some(priority)) if direct_beats_secure(priority, binding.priority) => {
                Some(RouteSelection::Direct)
            }
            (Some(binding), _) => Some(RouteSelection::Secure(binding)),
            (None, Some(_)) => Some(RouteSelection::Direct),
            (None, None) => None,
        }
    }

    fn matching_domain_bindings(&self, domain: &str) -> Vec<&DomainSecureRoute> {
        let mut by_exit = BTreeMap::<&str, &DomainSecureRoute>::new();
        for (set_id, indices) in &self.domain_binding_indices {
            if !self
                .route_sets
                .site(*set_id)
                .is_some_and(|set| set.matches_domain(domain))
            {
                continue;
            }
            for index in indices {
                let route = &self.domain_bindings[*index];
                if !route.binding.healthy.load(Ordering::Relaxed) {
                    continue;
                }
                by_exit
                    .entry(&route.binding.exit)
                    .and_modify(|current| {
                        if route.binding.priority > current.binding.priority {
                            *current = route;
                        }
                    })
                    .or_insert(route);
            }
        }
        let mut candidates = by_exit.into_values().collect::<Vec<_>>();
        candidates.sort_by(|left, right| {
            right
                .binding
                .priority
                .cmp(&left.binding.priority)
                .then_with(|| left.binding.exit.cmp(&right.binding.exit))
        });
        candidates
    }

    pub(super) fn domain_candidates(&self, domain: &str) -> Vec<DomainResolutionCandidate> {
        let mut candidates = self
            .matching_domain_bindings(domain)
            .into_iter()
            .map(|route| DomainResolutionCandidate::Secure {
                binding: route.binding.clone(),
                upstream_dns: route.upstream_dns.clone(),
            })
            .collect::<Vec<_>>();
        if let Some(priority) = self.direct_domain_priority(domain) {
            candidates.push(DomainResolutionCandidate::Direct { priority });
        }
        candidates.sort_by_key(|candidate| {
            (
                std::cmp::Reverse(candidate.priority()),
                matches!(candidate, DomainResolutionCandidate::Direct { .. }),
            )
        });
        candidates
    }

    pub(super) fn direct_domain_priority(&self, domain: &str) -> Option<u32> {
        self.direct_domain_routes
            .iter()
            .filter(|(set_id, _)| {
                self.route_sets
                    .site(*set_id)
                    .is_some_and(|set| set.matches_domain(domain))
            })
            .map(|(_, priority)| *priority)
            .max()
    }

    pub(super) fn ensure_candidates(
        &self,
        destination: IpAddr,
        hint: Option<&crate::fake_ip::FakeRouteHint>,
    ) -> Vec<&str> {
        if let Some(hint) = hint {
            return self
                .domain_imports
                .iter()
                .filter(|route| {
                    self.route_sets
                        .site(route.set_id)
                        .is_some_and(|set| set.matches_domain(&hint.domain))
                })
                .flat_map(|route| {
                    route
                        .candidates
                        .iter()
                        .map(|candidate| candidate.node.as_str())
                })
                .collect();
        }
        self.imports
            .iter()
            .filter(|route| route.prefix.contains(&destination))
            .flat_map(|route| {
                route
                    .candidates
                    .iter()
                    .map(|candidate| candidate.node.as_str())
            })
            .collect()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    async fn authenticated_test_link() -> (Arc<crate::carrier::Link>, crate::carrier::LinkEndpoint)
    {
        let pair = crate::test_support::link_pair().await;
        (pair.client_link, pair.client_endpoint)
    }

    #[test]
    fn empty_and_direct_route_snapshots_cover_selection_boundaries() {
        let prefix: IpNet = "192.0.2.0/24".parse().unwrap();
        let imports = vec![crate::config::RouteImport {
            prefix,
            candidates: vec![crate::config::RouteCandidate {
                node: "exit".into(),
                priority: 100,
            }],
        }];
        let empty = RouteSnapshot::new(Vec::new(), imports.clone());
        assert!(
            empty
                .select_route("192.0.2.7".parse().unwrap(), None)
                .is_none()
        );
        assert_eq!(
            empty.ensure_candidates("192.0.2.7".parse().unwrap(), None),
            vec!["exit"]
        );
        assert!(empty.healthy_prefixes().next().is_none());
        assert!(!empty.has_healthy_domain_binding());
        assert!(empty.domain_candidates("example.com").is_empty());

        let direct = empty.with_direct_routes(vec![(prefix, 100)], Vec::new());
        assert!(matches!(
            direct.select_route("192.0.2.7".parse().unwrap(), None),
            Some(RouteSelection::Direct)
        ));
        assert_eq!(direct.healthy_prefixes().collect::<Vec<_>>(), vec![prefix]);
        assert!(matches!(
            direct.select_route(
                "203.0.113.7".parse().unwrap(),
                Some(&crate::fake_ip::FakeRouteHint {
                    domain: "example.com".into(),
                    preferred_route: Some(crate::fake_ip::RoutePreference::Direct),
                })
            ),
            Some(RouteSelection::Direct)
        ));
        assert!(
            direct
                .ensure_candidates("203.0.113.7".parse().unwrap(), None)
                .is_empty()
        );
        assert!(direct_beats_secure(101, 100));
        assert!(!direct_beats_secure(100, 100));
    }

    #[test]
    fn domain_route_snapshots_match_site_sets_and_direct_candidates() {
        let mut loader = crate::route_sets::RouteSetLoader::new(".");
        let set_id = loader.load_inline("example.com\n").unwrap();
        let registry = Arc::new(loader.finish());
        let snapshot = RouteSnapshot::new_with_domains(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![crate::config::DomainRouteImport {
                set_id,
                candidates: vec![crate::config::RouteCandidate {
                    node: "exit".into(),
                    priority: 90,
                }],
            }],
            registry,
        )
        .with_direct_routes(Vec::new(), vec![(set_id, 100)]);
        assert!(snapshot.has_healthy_domain_binding());
        assert_eq!(
            snapshot.direct_domain_priority("www.example.com"),
            Some(100)
        );
        assert_eq!(snapshot.direct_domain_priority("other.test"), None);
        assert_eq!(
            snapshot.ensure_candidates(
                "203.0.113.1".parse().unwrap(),
                Some(&crate::fake_ip::FakeRouteHint {
                    domain: "www.example.com".into(),
                    preferred_route: None,
                }),
            ),
            vec!["exit"]
        );
        assert!(matches!(
            snapshot.select_route(
                "203.0.113.1".parse().unwrap(),
                Some(&crate::fake_ip::FakeRouteHint {
                    domain: "www.example.com".into(),
                    preferred_route: None,
                }),
            ),
            Some(RouteSelection::Direct)
        ));
        assert!(matches!(
            snapshot.domain_candidates("www.example.com").as_slice(),
            [DomainResolutionCandidate::Direct { priority: 100 }]
        ));
    }

    #[tokio::test]
    async fn route_selection_covers_secure_direct_and_domain_precedence() {
        let (link, endpoint) = authenticated_test_link().await;
        let prefix: IpNet = "192.0.2.0/24".parse().unwrap();
        let make_binding = |exit: &str, priority: u32, healthy: bool, id: u8| SecureRoute {
            prefix,
            exit: exit.into(),
            priority,
            link: link.clone(),
            circuit_id: CircuitId([id; 16]),
            data_key: chacha20poly1305::Key::from([id; 32]),
            healthy: Arc::new(std::sync::atomic::AtomicBool::new(healthy)),
            lease_epoch: u64::from(id),
            send_gate: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            send_budget: Arc::new(std::sync::atomic::AtomicUsize::new(1200)),
        };
        let exit = make_binding("exit", 100, true, 1);
        let backup = make_binding("backup", 120, true, 2);
        let imports = vec![crate::config::RouteImport {
            prefix,
            candidates: vec![
                crate::config::RouteCandidate {
                    node: "exit".into(),
                    priority: 100,
                },
                crate::config::RouteCandidate {
                    node: "backup".into(),
                    priority: 120,
                },
                crate::config::RouteCandidate {
                    node: "missing".into(),
                    priority: 200,
                },
            ],
        }];
        let snapshot = RouteSnapshot::new(vec![exit.clone(), backup.clone()], imports);
        assert_eq!(snapshot.all_bindings().count(), 2);
        assert_eq!(snapshot.healthy_prefixes().count(), 2);
        assert!(matches!(
            snapshot.select_route("192.0.2.1".parse().unwrap(), None),
            Some(RouteSelection::Secure(binding)) if binding.exit == "backup"
        ));
        backup.healthy.store(false, Ordering::Release);
        assert!(matches!(
            snapshot.select_route("192.0.2.1".parse().unwrap(), None),
            Some(RouteSelection::Secure(binding)) if binding.exit == "exit"
        ));
        let direct =
            RouteSnapshot::new(vec![exit.clone(), backup.clone()], snapshot.imports.clone())
                .with_direct_routes(vec![(prefix, 101)], Vec::new());
        assert!(matches!(
            direct.select_route("192.0.2.1".parse().unwrap(), None),
            Some(RouteSelection::Direct)
        ));
        let tie = RouteSnapshot::new(vec![exit.clone(), backup.clone()], snapshot.imports.clone())
            .with_direct_routes(vec![(prefix, 100)], Vec::new());
        assert!(matches!(
            tie.select_route("192.0.2.1".parse().unwrap(), None),
            Some(RouteSelection::Secure(_))
        ));
        assert!(
            tie.select_route(
                "203.0.113.1".parse().unwrap(),
                Some(&crate::fake_ip::FakeRouteHint {
                    domain: "unused.example".into(),
                    preferred_route: Some(crate::fake_ip::RoutePreference::Exit("exit".into())),
                }),
            )
            .is_none()
        );

        let mut loader = crate::route_sets::RouteSetLoader::new(".");
        let set_id = loader.load_inline("example.com\n").unwrap();
        let registry = Arc::new(loader.finish());
        let domain = RouteSnapshot::new_with_domains(
            vec![exit],
            Vec::new(),
            vec![(
                set_id,
                make_binding("exit", 90, true, 3),
                Arc::from([crate::config::DnsServer::from_socket_addr(
                    "192.0.2.53:53".parse().unwrap(),
                )]),
            )],
            Vec::new(),
            registry,
        )
        .with_direct_routes(Vec::new(), vec![(set_id, 80)]);
        assert!(domain.has_healthy_domain_binding());
        assert!(matches!(
            domain.select_route(
                "203.0.113.2".parse().unwrap(),
                Some(&crate::fake_ip::FakeRouteHint {
                    domain: "www.example.com".into(),
                    preferred_route: Some(crate::fake_ip::RoutePreference::Exit("exit".into())),
                }),
            ),
            Some(RouteSelection::Secure(binding)) if binding.exit == "exit"
        ));
        assert!(matches!(
            domain.select_route(
                "203.0.113.2".parse().unwrap(),
                Some(&crate::fake_ip::FakeRouteHint {
                    domain: "www.example.com".into(),
                    preferred_route: Some(crate::fake_ip::RoutePreference::Direct),
                }),
            ),
            Some(RouteSelection::Direct)
        ));
        assert_eq!(
            domain.ensure_candidates(
                "203.0.113.2".parse().unwrap(),
                Some(&crate::fake_ip::FakeRouteHint {
                    domain: "www.example.com".into(),
                    preferred_route: None,
                }),
            ),
            Vec::<&str>::new()
        );
        assert_eq!(domain.domain_candidates("other.test").len(), 0);
        endpoint.close(0u32.into(), b"test complete");
    }

    #[test]
    fn direct_prefix_routes_keep_the_highest_priority() {
        let prefix: IpNet = "192.0.2.0/24".parse().unwrap();
        let snapshot = RouteSnapshot::new(Vec::new(), Vec::new())
            .with_direct_routes(vec![(prefix, 90), (prefix, 95)], Vec::new());
        assert_eq!(
            snapshot
                .prefix_choices
                .get(&prefix)
                .unwrap()
                .direct_priority,
            Some(95)
        );
        assert!(matches!(
            snapshot.select_route("192.0.2.1".parse().unwrap(), None),
            Some(RouteSelection::Direct)
        ));
        assert_eq!(
            snapshot.healthy_prefixes().collect::<Vec<_>>(),
            vec![prefix, prefix]
        );
    }

    #[tokio::test]
    async fn domain_snapshot_upgrades_same_exit_priority_and_sorts_candidates() {
        let (link, endpoint) = authenticated_test_link().await;
        let prefix: IpNet = "192.0.2.0/24".parse().unwrap();
        let dns: Arc<[crate::config::DnsServer]> =
            Arc::from([crate::config::DnsServer::from_socket_addr(
                "192.0.2.53:53".parse().unwrap(),
            )]);
        let make_binding = |exit: &str, priority: u32, id: u8| SecureRoute {
            prefix,
            exit: exit.into(),
            priority,
            link: link.clone(),
            circuit_id: CircuitId([id; 16]),
            data_key: chacha20poly1305::Key::from([id; 32]),
            healthy: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            lease_epoch: u64::from(id),
            send_gate: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            send_budget: Arc::new(std::sync::atomic::AtomicUsize::new(1200)),
        };
        let mut loader = crate::route_sets::RouteSetLoader::new(".");
        let set_id = loader.load_inline("example.com\n").unwrap();
        let registry = Arc::new(loader.finish());
        let snapshot = RouteSnapshot::new_with_domains(
            Vec::new(),
            Vec::new(),
            vec![
                (set_id, make_binding("exit", 100, 1), dns.clone()),
                (set_id, make_binding("exit", 200, 2), dns.clone()),
                (set_id, make_binding("backup", 200, 3), dns.clone()),
            ],
            Vec::new(),
            registry,
        );
        // matching_domain_bindings keeps only the highest-priority binding
        // per exit and orders equal priorities by exit name.
        let candidates = snapshot.domain_candidates("www.example.com");
        let exits = candidates
            .iter()
            .map(|candidate| match candidate {
                DomainResolutionCandidate::Secure { binding, .. } => binding.exit.as_str(),
                DomainResolutionCandidate::Direct { .. } => "direct",
            })
            .collect::<Vec<_>>();
        assert_eq!(exits, vec!["backup", "exit"]);
        // The same-exit upgrade makes the preferred exit resolve at the
        // higher priority.
        assert!(matches!(
            snapshot.select_route(
                "203.0.113.1".parse().unwrap(),
                Some(&crate::fake_ip::FakeRouteHint {
                    domain: "www.example.com".into(),
                    preferred_route: Some(crate::fake_ip::RoutePreference::Exit("exit".into())),
                }),
            ),
            Some(RouteSelection::Secure(binding)) if binding.priority == 200
        ));
        // A direct route outranking every secure binding sorts first.
        let with_direct = snapshot.with_direct_routes(Vec::new(), vec![(set_id, 250)]);
        let candidates = with_direct.domain_candidates("www.example.com");
        assert!(matches!(
            candidates.as_slice(),
            [DomainResolutionCandidate::Direct { .. }, ..]
        ));
        endpoint.close(0u32.into(), b"test complete");
    }
}
