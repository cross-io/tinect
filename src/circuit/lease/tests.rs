use super::*;
use crate::test_support::{node, verifying_key};

#[test]
fn acknowledged_open_is_not_delivered_before_authorization_is_published() {
    let opens = CircuitOpenManager::default();
    let circuit_id = CircuitId([91; 16]);
    let link_token = crate::link::LinkToken::default();
    let mut receiver = opens.register(
        17,
        circuit_id,
        verifying_key("peer-key"),
        Vec::new(),
        None,
        link_token,
    );

    let authorization_lock = opens.authorized_links.lock();
    let opens_for_resolve = opens.clone();
    let resolve = std::thread::spawn(move || {
        opens_for_resolve.resolve(
            17,
            circuit_id,
            &verifying_key("peer-key"),
            OpenResult::Acknowledged,
        )
    });

    std::thread::sleep(std::time::Duration::from_millis(20));
    assert!(
        receiver.try_recv().is_err(),
        "ACK must wait until its authorization can be published"
    );
    drop(authorization_lock);

    assert!(resolve.join().unwrap());
    assert_eq!(receiver.try_recv().unwrap(), OpenResult::Acknowledged);
    assert!(opens.is_authorized(17, circuit_id));
}

#[test]
fn revoked_link_drops_ack_after_waiter_is_removed() {
    let opens = CircuitOpenManager::default();
    let circuit_id = CircuitId([92; 16]);
    let link_token = crate::link::LinkToken::default();
    let mut receiver = opens.register(
        18,
        circuit_id,
        verifying_key("peer-key"),
        Vec::new(),
        None,
        link_token.clone(),
    );

    let authorization_lock = opens.authorized_links.lock();
    let opens_for_resolve = opens.clone();
    let resolve = std::thread::spawn(move || {
        opens_for_resolve.resolve(
            18,
            circuit_id,
            &verifying_key("peer-key"),
            OpenResult::Acknowledged,
        )
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
    while !opens.waiters.lock().is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "resolve must remove the waiter before waiting on authorization"
        );
        std::thread::yield_now();
    }

    link_token.revoke();
    drop(authorization_lock);

    assert!(!resolve.join().unwrap());
    assert_eq!(
        receiver.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    );
}

#[test]
fn cancelling_attempt_removes_ack_authorization() {
    let opens = CircuitOpenManager::default();
    let circuit_id = CircuitId([93; 16]);
    let identity = crate::reconcile::CircuitIdentity {
        destination: "exit".into(),
        ordered_path: vec![node("source"), node("exit")],
        first_hop_link_instance: 19,
    };
    opens.set_desired_guard("exit", Some(identity.clone()), 0, false);
    let attempt = opens
        .begin_attempt("exit", circuit_id, identity, 0, 19)
        .expect("attempt should be registered");
    let receiver = opens.register_for_attempt(
        &attempt,
        verifying_key("peer-key"),
        Vec::new(),
        crate::link::LinkToken::default(),
    );
    assert!(opens.resolve(
        19,
        circuit_id,
        &verifying_key("peer-key"),
        OpenResult::Acknowledged
    ));
    assert!(opens.is_authorized(19, circuit_id));

    opens.cancel_attempt(&attempt);

    assert!(!opens.is_authorized(19, circuit_id));
    drop(receiver);
}

#[tokio::test]
async fn cancelled_open_drops_late_ack_without_authorization() {
    let opens = CircuitOpenManager::default();
    let circuit_id = CircuitId([94; 16]);
    let identity = crate::reconcile::CircuitIdentity {
        destination: "exit".into(),
        ordered_path: vec![node("source"), node("exit")],
        first_hop_link_instance: 20,
    };
    opens.set_desired_guard("exit", Some(identity.clone()), 0, false);
    let attempt = opens
        .begin_attempt("exit", circuit_id, identity, 0, 20)
        .expect("attempt should be registered");
    let receiver = opens.register_for_attempt(
        &attempt,
        verifying_key("peer-key"),
        Vec::new(),
        crate::link::LinkToken::default(),
    );

    opens.cancel_attempt(&attempt);
    assert!(!opens.resolve(
        20,
        circuit_id,
        &verifying_key("peer-key"),
        OpenResult::Acknowledged
    ));
    assert!(receiver.await.is_err());
    assert!(!opens.is_authorized(20, circuit_id));
}

#[tokio::test]
async fn withdrawing_active_snapshot_wakes_worker_and_prevents_stale_route_use() {
    let opens = CircuitOpenManager::default();
    let id = CircuitId([6; 16]);
    opens.activate(
        "exit".into(),
        id,
        chacha20poly1305::Key::from([1; 32]),
        9,
        (vec![node("source"), node("relay"), node("exit")], 1200),
    );
    assert!(opens.is_active("exit", id));
    let generation = opens.active_generation();
    let opens_for_wait = opens.clone();
    let changed = tokio::spawn(async move { opens_for_wait.wait_active_change(generation).await });
    tokio::task::yield_now().await;
    opens.deactivate("exit", id);
    tokio::time::timeout(std::time::Duration::from_millis(10), changed)
        .await
        .expect("withdrawal wakes an idle renewal worker")
        .expect("renewal wait task completes");
    assert!(!opens.is_active("exit", id));
    assert!(opens.active_for("exit", 9).is_none());
}

#[tokio::test]
async fn circuit_broken_invalidates_only_the_matching_active_lease() {
    let opens = CircuitOpenManager::default();
    let id = CircuitId([7; 16]);
    opens.activate(
        "exit".into(),
        id,
        chacha20poly1305::Key::from([2; 32]),
        17,
        (vec![node("source"), node("relay"), node("exit")], 1200),
    );

    // The feedback no longer carries the local-only nonce.  The exact
    // first-hop Link instance plus CircuitId is the source-side token.
    assert!(opens.invalidate_circuit(17, id));
    assert!(!opens.is_active("exit", id));
}

#[tokio::test]
async fn circuit_invalidation_feedback_matches_link_and_circuit_id() {
    let opens = CircuitOpenManager::default();
    let id = CircuitId([18; 16]);
    opens.activate(
        "exit".into(),
        id,
        chacha20poly1305::Key::from([3; 32]),
        23,
        (vec![node("source"), node("relay"), node("exit")], 1200),
    );
    assert!(!opens.invalidate_circuit(24, id));
    assert!(opens.is_active("exit", id));
    assert!(opens.invalidate_circuit(23, id));
    assert!(!opens.is_active("exit", id));
    assert!(!opens.invalidate_circuit(23, id));
}

#[tokio::test]
async fn active_circuit_retains_path_inner_mtu_bound() {
    let opens = CircuitOpenManager::default();
    opens.activate(
        "exit".into(),
        CircuitId([9; 16]),
        chacha20poly1305::Key::from([4; 32]),
        12,
        (vec![node("source"), node("relay"), node("exit")], 1196),
    );
    assert_eq!(opens.active_path_inner_mtu("exit", 12), Some(1196));
    assert_eq!(opens.active_path_inner_mtu("exit", 13), None);
    opens.activate(
        "direct-exit".into(),
        CircuitId([10; 16]),
        chacha20poly1305::Key::from([5; 32]),
        12,
        (vec![node("source"), node("exit")], 1460),
    );
    assert_eq!(opens.active_path_inner_mtu("direct-exit", 12), Some(1460));
}

#[tokio::test]
async fn stale_open_ack_cannot_commit_after_desired_identity_changes() {
    let opens = CircuitOpenManager::default();
    let identity = crate::reconcile::CircuitIdentity {
        destination: "exit".into(),
        ordered_path: vec![node("source"), node("relay"), node("exit")],
        first_hop_link_instance: 7,
    };
    opens.set_desired_guard("exit", Some(identity.clone()), 0, false);
    let circuit_id = CircuitId([19; 16]);
    let attempt = opens
        .begin_attempt("exit", circuit_id, identity, 0, 7)
        .expect("one OPEN attempt is admitted");
    let waiter = opens.register(
        7,
        circuit_id,
        verifying_key("destination-key"),
        vec![verifying_key("destination-key")],
        None,
        crate::link::LinkToken::default(),
    );
    assert!(opens.resolve(
        7,
        circuit_id,
        &verifying_key("destination-key"),
        OpenResult::Acknowledged,
    ));
    assert_eq!(waiter.await.unwrap(), OpenResult::Acknowledged);
    opens.set_desired_guard(
        "exit",
        Some(crate::reconcile::CircuitIdentity {
            destination: "exit".into(),
            ordered_path: vec![node("source"), node("exit")],
            first_hop_link_instance: 7,
        }),
        0,
        false,
    );
    assert!(matches!(
        opens.commit_if_current(
            &attempt,
            chacha20poly1305::Key::from([8; 32]),
            attempt.identity.ordered_path.clone(),
            1200,
        ),
        Err(CommitError::StaleAttempt)
    ));
    assert!(!opens.is_active("exit", circuit_id));
    assert!(
        opens
            .begin_attempt(
                "exit",
                CircuitId([20; 16]),
                crate::reconcile::CircuitIdentity {
                    destination: "exit".into(),
                    ordered_path: vec![node("source"), node("exit")],
                    first_hop_link_instance: 7,
                },
                0,
                7,
            )
            .is_some()
    );
    assert!(!opens.is_authorized(7, circuit_id));
    opens.deactivate("exit", circuit_id);
}

#[tokio::test]
async fn older_resolution_cannot_rewind_the_current_desired_guard() {
    let opens = CircuitOpenManager::default();
    let current = crate::reconcile::ResolvedPath {
        destination: "exit".into(),
        ordered_path: vec![node("source"), node("relay"), node("exit")],
        first_hop_link_instance: 31,
        candidate_rank: 0,
        verified_inner_mtu: 1300,
        capacity_vector: CapacityVector {
            edges: vec![
                CapacityEdge {
                    from: node("source"),
                    to: node("relay"),
                    capacity: 1300,
                    generation: 8,
                },
                CapacityEdge {
                    from: node("relay"),
                    to: node("exit"),
                    capacity: 1300,
                    generation: 8,
                },
            ],
        },
        proof_valid_until: 100,
    };
    opens.set_desired_resolution(
        "exit",
        crate::reconcile::DesiredResolution {
            generation: 8,
            config_generation: 0,
            path: Some(current.clone()),
            availability: crate::reconcile::Availability::Ready,
            resolved_at: std::time::SystemTime::now(),
        },
    );
    let stale = crate::reconcile::DesiredResolution {
        generation: 7,
        config_generation: 0,
        path: Some(crate::reconcile::ResolvedPath {
            ordered_path: vec![node("source"), node("old-relay"), node("exit")],
            ..current.clone()
        }),
        availability: crate::reconcile::Availability::Ready,
        resolved_at: std::time::SystemTime::now(),
    };
    opens.set_desired_resolution("exit", stale);
    let attempt = opens
        .begin_attempt("exit", CircuitId([23; 16]), current.identity(), 0, 31)
        .expect("current desired resolution remains usable");
    let waiter = opens.register(
        31,
        attempt.circuit_id,
        verifying_key("destination-key"),
        vec![],
        None,
        crate::link::LinkToken::default(),
    );
    assert!(opens.resolve(
        31,
        attempt.circuit_id,
        &verifying_key("destination-key"),
        OpenResult::Acknowledged,
    ));
    assert_eq!(waiter.await.unwrap(), OpenResult::Acknowledged);
    let active = opens
        .commit_if_current(
            &attempt,
            chacha20poly1305::Key::from([3; 32]),
            current.ordered_path.clone(),
            1300,
        )
        .unwrap();
    assert_eq!(active.path, current.ordered_path);
}

#[tokio::test]
async fn active_budget_can_shrink_without_closing_lease() {
    let opens = CircuitOpenManager::default();
    opens.activate(
        "exit".into(),
        CircuitId([20; 16]),
        chacha20poly1305::Key::from([9; 32]),
        7,
        (vec![node("source"), node("exit")], 1400),
    );
    let (epoch, gate, budget) = opens
        .active_send_context("exit", 7)
        .expect("active snapshot");
    assert!(gate.load(Ordering::Acquire));
    assert_eq!(epoch, 1);
    assert_eq!(budget.load(Ordering::Acquire), 1400);
    assert!(opens.update_active_budget_with_vector(
        "exit",
        7,
        1500,
        1100,
        CapacityVector {
            edges: vec![CapacityEdge {
                from: node("source"),
                to: node("exit"),
                capacity: 1100,
                generation: 1,
            }],
        },
    ));
    assert!(opens.is_active("exit", CircuitId([20; 16])));
    assert_eq!(budget.load(Ordering::Acquire), 1100);
    assert!(opens.update_active_budget("exit", 7, 1500, 1500));
    assert_eq!(budget.load(Ordering::Acquire), 1100);
    assert!(opens.update_active_budget_with_vector(
        "exit",
        7,
        1500,
        1500,
        CapacityVector {
            edges: vec![CapacityEdge {
                from: node("source"),
                to: node("exit"),
                capacity: 1500,
                generation: 2,
            }],
        },
    ));
    assert_eq!(budget.load(Ordering::Acquire), 1400);
    opens.deactivate("exit", CircuitId([20; 16]));
    assert!(!gate.load(Ordering::Acquire));
}

#[tokio::test]
async fn config_generation_invalidates_ack_even_when_guard_is_stale() {
    let opens = CircuitOpenManager::default();
    let identity = crate::reconcile::CircuitIdentity {
        destination: "exit".into(),
        ordered_path: vec![node("source"), node("exit")],
        first_hop_link_instance: 21,
    };
    opens.set_desired_guard("exit", Some(identity.clone()), 0, false);
    let attempt = opens
        .begin_attempt("exit", CircuitId([21; 16]), identity, 0, 21)
        .unwrap();
    opens.bump_config_generation();
    assert!(matches!(
        opens.commit_if_current(
            &attempt,
            chacha20poly1305::Key::from([1; 32]),
            attempt.identity.ordered_path.clone(),
            1200,
        ),
        Err(CommitError::StaleAttempt)
    ));
}

#[tokio::test]
async fn stale_capacity_event_cannot_raise_or_rewrite_active_budget() {
    let opens = CircuitOpenManager::default();
    opens.activate(
        "exit".into(),
        CircuitId([22; 16]),
        chacha20poly1305::Key::from([2; 32]),
        22,
        (vec![node("source"), node("exit")], 1400),
    );
    let before_capacity_event = opens.active_generation();
    let first = opens.update_active_link_capacity(22, 1100, 4);
    assert_eq!(first, 1);
    tokio::time::timeout(
        std::time::Duration::from_millis(10),
        opens.wait_active_change(before_capacity_event),
    )
    .await
    .expect("a changed local capacity must wake route refresh");
    assert_eq!(opens.active_path_inner_mtu("exit", 22), Some(1100));
    let after_capacity_event = opens.active_generation();
    assert_eq!(opens.update_active_link_capacity(22, 1500, 3), 0);
    assert_eq!(opens.active_generation(), after_capacity_event);
    assert_eq!(opens.active_path_inner_mtu("exit", 22), Some(1100));
}

#[tokio::test]
async fn preferred_migration_readiness_is_stable_and_single_flight() {
    let opens = CircuitOpenManager::default();
    let path = vec![node("source"), node("relay"), node("exit")];
    let identity = crate::reconcile::CircuitIdentity {
        destination: "exit".into(),
        ordered_path: path.clone(),
        first_hop_link_instance: 7,
    };
    assert!(matches!(
        opens.migration_readiness("exit", &identity, true, std::time::Duration::from_millis(2)),
        Some(MigrationReadiness::PendingUntil(_))
    ));
    tokio::time::sleep(std::time::Duration::from_millis(3)).await;
    assert_eq!(
        opens.migration_readiness("exit", &identity, true, std::time::Duration::from_millis(2)),
        Some(MigrationReadiness::Ready)
    );
    opens.begin_migration("exit");
    assert!(opens.migration_overdue("exit", std::time::Duration::ZERO));
    let replacement_identity = crate::reconcile::CircuitIdentity {
        first_hop_link_instance: 8,
        ..identity.clone()
    };
    opens.reset_migration_readiness("exit");
    assert!(matches!(
        opens.migration_readiness(
            "exit",
            &replacement_identity,
            true,
            std::time::Duration::from_millis(2),
        ),
        Some(MigrationReadiness::PendingUntil(_))
    ));
    opens.reset_migration_readiness("exit");
    assert!(matches!(
        opens.migration_readiness("exit", &identity, true, std::time::Duration::from_millis(2)),
        Some(MigrationReadiness::PendingUntil(_))
    ));
    assert_eq!(
        opens.migration_readiness(
            "exit",
            &identity,
            false,
            std::time::Duration::from_millis(2),
        ),
        None
    );
    assert_eq!(
        opens.migration_readiness("exit", &identity, true, std::time::Duration::MAX),
        Some(MigrationReadiness::Pending)
    );
    let claim = opens.claim_worker("exit").expect("first claim");
    assert!(opens.claim_worker("exit").is_none());
    drop(claim);
    assert!(opens.claim_worker("exit").is_some());
    opens.reset_migration_readiness("exit");
    assert!(opens.migration_snapshot("exit").is_none());
}

#[tokio::test]
async fn link_removal_wakes_worker_even_if_notification_precedes_wait() {
    let opens = CircuitOpenManager::default();
    let id = CircuitId([7; 16]);
    opens.activate(
        "relay".into(),
        id,
        chacha20poly1305::Key::from([2; 32]),
        10,
        (vec![node("source"), node("relay")], 1200),
    );
    let generation = opens.active_generation();
    opens.remove_link(10, crate::link::LinkToken::default());
    tokio::time::timeout(
        std::time::Duration::from_millis(10),
        opens.wait_active_change(generation),
    )
    .await
    .expect("link removal must not leave an idle worker asleep");
    assert!(!opens.is_active("relay", id));
}

#[tokio::test]
async fn link_addition_restarts_pending_reconciliation_without_waiting_backoff() {
    let opens = CircuitOpenManager::default();
    let generation = opens.active_generation();
    opens.request_reconcile();
    tokio::time::timeout(
        std::time::Duration::from_millis(10),
        opens.wait_active_change(generation),
    )
    .await
    .expect("new first-hop Link wakes a pending circuit worker");
}

#[tokio::test]
async fn sequence_rebuild_request_is_deduplicated_and_wakes_worker() {
    let opens = CircuitOpenManager::default();
    let generation = opens.active_generation();
    opens.request_rebuild("exit");
    assert!(opens.take_rebuild_request("exit"));
    assert!(!opens.take_rebuild_request("exit"));
    tokio::time::timeout(
        std::time::Duration::from_millis(10),
        opens.wait_active_change(generation),
    )
    .await
    .expect("sequence exhaustion must wake the persistent circuit worker");
}

#[tokio::test]
async fn ensure_requests_are_deduplicated_without_a_growing_queue() {
    let opens = CircuitOpenManager::default();
    opens.request_ensure("exit");
    opens.request_ensure("exit");
    opens.request_ensure("relay");
    let mut requests = opens.wait_for_ensure_requests().await;
    requests.sort();
    assert_eq!(requests, vec!["exit", "relay"]);

    let pending = opens.clone();
    let waiter = tokio::spawn(async move { pending.wait_for_ensure_requests().await });
    opens.request_ensure("exit");
    assert_eq!(waiter.await.unwrap(), vec!["exit"]);
}

#[tokio::test]
async fn removing_circuit_drops_its_receiver_session_immediately() {
    let source = crate::identity::generate();
    let sessions = SessionManager::default();
    let id = CircuitId([8; 16]);
    sessions.install_open(
        11,
        id,
        source.verifying_key(),
        chacha20poly1305::Key::from([3; 32]),
    );
    sessions.remove_circuit(11, id);
    let mut frame = vec![0_u8; crypto::FRAME_OVERHEAD];
    frame[..16].copy_from_slice(&id.0);
    assert!(matches!(
        sessions.open_data(11, &frame),
        Err(crypto::CryptoError::UnknownSession)
    ));
}

#[tokio::test]
async fn circuit_open_lifecycle_covers_authorization_cleanup_and_active_queries() {
    let opens = CircuitOpenManager::default();
    let identity = crate::reconcile::CircuitIdentity {
        destination: "exit".into(),
        ordered_path: vec![node("source"), node("exit")],
        first_hop_link_instance: 41,
    };
    opens.set_desired_guard("exit", Some(identity.clone()), 0, true);
    assert!(opens.desired_is_hard_revoked("exit"));
    opens.set_desired_guard("ready", Some(identity.clone()), 0, false);
    assert!(!opens.desired_is_hard_revoked("ready"));

    let circuit_id = CircuitId([41; 16]);
    let waiter = opens.register(
        41,
        circuit_id,
        verifying_key("expected"),
        vec![verifying_key("reject")],
        None,
        crate::link::LinkToken::default(),
    );
    assert!(!opens.resolve(
        41,
        circuit_id,
        &verifying_key("wrong"),
        OpenResult::Acknowledged,
    ));
    assert!(!opens.resolve(
        41,
        circuit_id,
        &verifying_key("wrong"),
        OpenResult::Rejected {
            retryable: false,
            reason_code: crate::control::OpenRejectReason::Generic.into(),
        },
    ));
    assert!(opens.resolve(
        41,
        circuit_id,
        &verifying_key("reject"),
        OpenResult::Rejected {
            retryable: true,
            reason_code: crate::control::OpenRejectReason::MissingNextHop.into(),
        },
    ));
    assert_eq!(
        waiter.await.unwrap(),
        OpenResult::Rejected {
            retryable: true,
            reason_code: crate::control::OpenRejectReason::MissingNextHop.into()
        }
    );
    assert!(!opens.is_authorized(41, circuit_id));

    let attempt = opens
        .begin_attempt("ready", circuit_id, identity.clone(), 0, 41)
        .unwrap();
    assert!(
        opens
            .begin_attempt("ready", CircuitId([42; 16]), identity.clone(), 0, 41,)
            .is_none()
    );
    opens.cancel_attempt(&attempt);
    assert!(
        opens
            .begin_attempt("ready", circuit_id, identity, 0, 41)
            .is_some()
    );

    opens.activate(
        "ready".into(),
        circuit_id,
        chacha20poly1305::Key::from([41; 32]),
        41,
        (vec![node("source"), node("exit")], 1300),
    );
    let active = opens.active_for_destination("ready").unwrap();
    assert_eq!(active.circuit_id, circuit_id);
    assert_eq!(opens.active_circuits().len(), 1);
    assert!(opens.is_active("ready", circuit_id));
    assert!(opens.active_for("ready", 41).is_some());
    assert!(opens.active_for("ready", 99).is_none());
    assert!(opens.active_send_context("ready", 99).is_none());
    assert!(!opens.update_active_budget("ready", 99, 1400, 1400));
    assert!(!opens.update_active_budget_for_lease(
        ("ready", circuit_id, &[node("source"), node("other")], 41),
        1400,
        1400,
        CapacityVector::default(),
    ));

    opens.remove_link(41, crate::link::LinkToken::default());
    assert!(!opens.is_active("ready", circuit_id));
    assert!(!opens.is_authorized(41, circuit_id));
    assert!(opens.active_for_destination("ready").is_none());
}

#[tokio::test]
async fn circuit_open_commit_rejects_hard_revocation_and_unauthorized_attempts() {
    let opens = CircuitOpenManager::default();
    let identity = crate::reconcile::CircuitIdentity {
        destination: "exit".into(),
        ordered_path: vec![node("source"), node("exit")],
        first_hop_link_instance: 51,
    };
    opens.set_desired_guard("exit", Some(identity.clone()), 0, true);
    let attempt = opens
        .begin_attempt("exit", CircuitId([51; 16]), identity, 0, 51)
        .unwrap();
    assert!(matches!(
        opens.commit_if_current(
            &attempt,
            chacha20poly1305::Key::from([51; 32]),
            attempt.identity.ordered_path.clone(),
            1200,
        ),
        Err(CommitError::HardRevoked)
    ));

    let identity = crate::reconcile::CircuitIdentity {
        destination: "other".into(),
        ordered_path: vec![node("source"), node("other")],
        first_hop_link_instance: 52,
    };
    opens.set_desired_guard("other", Some(identity.clone()), 0, false);
    let attempt = opens
        .begin_attempt("other", CircuitId([52; 16]), identity, 0, 52)
        .unwrap();
    assert!(matches!(
        opens.commit_if_current(
            &attempt,
            chacha20poly1305::Key::from([52; 32]),
            attempt.identity.ordered_path.clone(),
            1200,
        ),
        Err(CommitError::Unauthorized)
    ));
}

#[tokio::test]
async fn circuit_ids_share_a_random_prefix_and_monotonic_counter() {
    let opens = CircuitOpenManager::default();
    let first = opens.next_circuit_id();
    let second = opens.next_circuit_id();
    let third = opens.clone().next_circuit_id();

    assert_eq!(&first.0[..8], &second.0[..8]);
    assert_eq!(&second.0[..8], &third.0[..8]);
    let first_counter = u64::from_be_bytes(first.0[8..].try_into().unwrap());
    let second_counter = u64::from_be_bytes(second.0[8..].try_into().unwrap());
    let third_counter = u64::from_be_bytes(third.0[8..].try_into().unwrap());
    assert_eq!(second_counter, first_counter + 1);
    assert_eq!(third_counter, second_counter + 1);
    assert_ne!(first, second);
    assert_ne!(second, third);
}

#[tokio::test]
async fn preserves_inner_packet() {
    let circuit_id = CircuitId([42; 16]);
    let key = chacha20poly1305::Key::from([3; 32]);
    let mut sender = crypto::SenderSession::from_key(circuit_id, key);
    let frame = sender.encrypt(b"inner-packet").unwrap().to_vec();
    let sessions = SessionManager::default();
    let source = crate::identity::generate();
    sessions.install_open(1, circuit_id, source.verifying_key(), key);
    let (opened_id, direction, opened_source, packet) = sessions.open_data(1, &frame).unwrap();
    assert_eq!(opened_id, circuit_id);
    assert_eq!(direction, crypto::DataDirection::Forward);
    assert_eq!(opened_source, source.verifying_key());
    assert_eq!(packet, b"inner-packet");
}

#[tokio::test]
async fn relay_preserves_end_to_end_ciphertext() {
    let source = crate::identity::generate();
    let circuit_id = CircuitId([8; 16]);
    let key = chacha20poly1305::Key::from([9; 32]);
    let mut sender = crate::crypto::SenderSession::from_key(circuit_id, key);
    let mut relayed = sender.encrypt(b"ip-packet").unwrap().to_vec();
    let sessions = SessionManager::default();
    sessions.install_open(2, circuit_id, source.verifying_key(), key);
    let (_, _, opened_source, plaintext) = sessions.open_data(2, &relayed).unwrap();
    assert_eq!(opened_source, source.verifying_key());
    assert_eq!(plaintext, b"ip-packet");
    let last = relayed.len() - 1;
    relayed[last] ^= 1;
    // The sequence is already consumed, so the cheap pre-decrypt replay
    // check fires before the AEAD can report the tamper. Either way the
    // frame is dropped; tamper on a fresh sequence still authenticates.
    assert_eq!(
        sessions.open_data(2, &relayed),
        Err(crypto::CryptoError::Replay)
    );
    let mut fresh = sender.encrypt(b"ip-packet-2").unwrap().to_vec();
    let fresh_last = fresh.len() - 1;
    fresh[fresh_last] ^= 1;
    assert_eq!(
        sessions.open_data(2, &fresh),
        Err(crypto::CryptoError::Authentication)
    );
}

#[tokio::test]
async fn reliable_session_setup_installs_before_datagrams_and_acknowledges() {
    let source = crate::identity::generate();
    let circuit_id = CircuitId([77; 16]);
    let key = chacha20poly1305::Key::from([11; 32]);
    let mut sender = crypto::SenderSession::from_key(circuit_id, key);
    let data = sender.encrypt(b"packet").unwrap().to_vec();
    let sessions = SessionManager::default();
    sessions.install_open(9, circuit_id, source.verifying_key(), key);
    let (opened_id, direction, opened_source, packet) = sessions.open_data(9, &data).unwrap();
    assert_eq!(opened_id, circuit_id);
    assert_eq!(direction, crypto::DataDirection::Forward);
    assert_eq!(opened_source, source.verifying_key());
    assert_eq!(packet, b"packet");
}

#[tokio::test]
async fn clear_ack_drops_stale_waiter_so_late_ack_is_ignored() {
    let sessions = SessionManager::default();
    let source = crate::identity::generate();
    let first = CircuitId([3; 16]);
    let second = CircuitId([4; 16]);
    let key = chacha20poly1305::Key::from([12; 32]);
    sessions.install_open(3, first, source.verifying_key(), key);
    sessions.install_open(3, second, source.verifying_key(), key);
    sessions.remove_circuit(3, first);
    let mut sender = crypto::SenderSession::from_key(first, key);
    let stale = sender.encrypt(b"stale").unwrap().to_vec();
    assert_eq!(
        sessions.open_data(3, &stale),
        Err(crypto::CryptoError::UnknownSession)
    );
    let mut current_sender = crypto::SenderSession::from_key(second, key);
    let current = current_sender.encrypt(b"current").unwrap().to_vec();
    assert_eq!(sessions.open_data(3, &current).unwrap().3, b"current");
}

#[tokio::test]
async fn stale_ack_epoch_does_not_complete_newer_setup() {
    let sessions = SessionManager::default();
    let source = crate::identity::generate();
    let circuit_id = CircuitId([9; 16]);
    let key = chacha20poly1305::Key::from([13; 32]);
    sessions.install_open(5, circuit_id, source.verifying_key(), key);
    let mut sender = crypto::SenderSession::from_key(circuit_id, key);
    let first = sender.encrypt(b"first").unwrap().to_vec();
    assert_eq!(sessions.open_data(5, &first).unwrap().3, b"first");
    sessions.remove_link(5);
    let second = sender.encrypt(b"second").unwrap().to_vec();
    assert_eq!(
        sessions.open_data(5, &second),
        Err(crypto::CryptoError::UnknownSession)
    );
}

#[tokio::test]
async fn install_init_resend_is_idempotent_and_reackable() {
    let source = crate::identity::generate();
    let circuit_id = CircuitId([42; 16]);
    let key = chacha20poly1305::Key::from([14; 32]);
    let sessions = SessionManager::default();
    sessions.install_open(1, circuit_id, source.verifying_key(), key);
    sessions.install_open(1, circuit_id, source.verifying_key(), key);
    let mut sender = crypto::SenderSession::from_key(circuit_id, key);
    let first = sender.encrypt(b"first").unwrap().to_vec();
    let second = sender.encrypt(b"second").unwrap().to_vec();
    assert_eq!(sessions.open_data(1, &first).unwrap().3, b"first");
    assert_eq!(sessions.open_data(1, &second).unwrap().3, b"second");
}

#[tokio::test]
async fn open_ack_is_bound_to_link_and_circuit_token() {
    let opens = CircuitOpenManager::default();
    let stale_id = CircuitId([11; 16]);
    let current_id = CircuitId([12; 16]);
    let stale = opens.register(
        7,
        stale_id,
        verifying_key("exit-key"),
        Vec::new(),
        None,
        crate::link::LinkToken::default(),
    );
    opens.clear(7, stale_id);
    let current = opens.register(
        7,
        current_id,
        verifying_key("exit-key"),
        Vec::new(),
        None,
        crate::link::LinkToken::default(),
    );
    assert!(!opens.resolve(
        7,
        stale_id,
        &verifying_key("exit-key"),
        OpenResult::Acknowledged
    ));
    assert!(opens.resolve(
        7,
        current_id,
        &verifying_key("exit-key"),
        OpenResult::Acknowledged
    ));
    assert_eq!(current.await.unwrap(), OpenResult::Acknowledged);
    drop(stale);
}

#[tokio::test]
async fn link_token_revocation_blocks_late_ack_without_tombstone_history() {
    let opens = CircuitOpenManager::default();
    let circuit_id = CircuitId([16; 16]);
    let link_token = crate::link::LinkToken::default();
    let waiter = opens.register(
        17,
        circuit_id,
        verifying_key("exit-key"),
        Vec::new(),
        None,
        link_token.clone(),
    );

    opens.remove_link(17, link_token.clone());
    assert!(waiter.await.is_err());
    assert!(!opens.resolve(
        17,
        circuit_id,
        &verifying_key("exit-key"),
        OpenResult::Acknowledged
    ));
    assert!(!opens.is_authorized(17, circuit_id));

    // A later Link receives a fresh token and remains independent of the
    // revoked predecessor; no process-lifetime revoked-link set is needed.
    let replacement_token = crate::link::LinkToken::default();
    let replacement = opens.register(
        18,
        circuit_id,
        verifying_key("exit-key"),
        Vec::new(),
        None,
        replacement_token,
    );
    assert!(opens.resolve(
        18,
        circuit_id,
        &verifying_key("exit-key"),
        OpenResult::Acknowledged
    ));
    assert_eq!(replacement.await.unwrap(), OpenResult::Acknowledged);
    assert!(opens.is_authorized(18, circuit_id));
}

#[tokio::test]
async fn renew_ack_waiter_requires_the_expected_counter() {
    let opens = CircuitOpenManager::default();
    let circuit_id = CircuitId([15; 16]);
    let waiter = opens.register(
        7,
        circuit_id,
        verifying_key("exit-key"),
        Vec::new(),
        Some(2),
        crate::link::LinkToken::default(),
    );

    assert!(!opens.resolve(
        7,
        circuit_id,
        &verifying_key("exit-key"),
        OpenResult::RenewAcknowledged { counter: 1 },
    ));
    assert!(opens.resolve(
        7,
        circuit_id,
        &verifying_key("exit-key"),
        OpenResult::RenewAcknowledged { counter: 2 },
    ));
    assert_eq!(
        waiter.await.unwrap(),
        OpenResult::RenewAcknowledged { counter: 2 }
    );
}

#[tokio::test]
async fn open_rejection_is_delivered_without_affecting_other_attempts() {
    let opens = CircuitOpenManager::default();
    let first_id = CircuitId([12; 16]);
    let second_id = CircuitId([13; 16]);
    let first = opens.register(
        7,
        first_id,
        verifying_key("exit-key"),
        vec![verifying_key("relay-key")],
        None,
        crate::link::LinkToken::default(),
    );
    let second = opens.register(
        7,
        second_id,
        verifying_key("exit-key"),
        Vec::new(),
        None,
        crate::link::LinkToken::default(),
    );
    assert!(opens.resolve(
        7,
        first_id,
        &verifying_key("relay-key"),
        OpenResult::Rejected {
            retryable: true,
            reason_code: crate::control::OpenRejectReason::MissingNextHop.into(),
        },
    ));
    assert_eq!(
        first.await.unwrap(),
        OpenResult::Rejected {
            retryable: true,
            reason_code: crate::control::OpenRejectReason::MissingNextHop.into(),
        }
    );
    assert!(opens.resolve(
        7,
        second_id,
        &verifying_key("exit-key"),
        OpenResult::Acknowledged
    ));
    assert_eq!(second.await.unwrap(), OpenResult::Acknowledged);
}

#[tokio::test]
async fn fallback_attempt_commits_when_its_candidate_guard_is_current() {
    let opens = CircuitOpenManager::default();
    let circuit_id = CircuitId([42; 16]);
    let identity = crate::reconcile::CircuitIdentity {
        destination: "exit".into(),
        ordered_path: vec![node("source"), node("exit")],
        first_hop_link_instance: 7,
    };
    opens.set_desired_resolution(
        "exit",
        crate::reconcile::DesiredResolution {
            generation: 2,
            config_generation: 0,
            path: Some(crate::reconcile::ResolvedPath {
                destination: "exit".into(),
                ordered_path: identity.ordered_path.clone(),
                first_hop_link_instance: identity.first_hop_link_instance,
                candidate_rank: 1,
                verified_inner_mtu: 1200,
                capacity_vector: CapacityVector::default(),
                proof_valid_until: u64::MAX,
            }),
            availability: crate::reconcile::Availability::Ready,
            resolved_at: std::time::SystemTime::now(),
        },
    );
    let attempt = opens
        .begin_attempt_with_capacity(OpenAttemptInput {
            destination: "exit".into(),
            circuit_id,
            identity,
            config_generation: 0,
            link_instance: 7,
            capacity_vector: CapacityVector::default(),
            route_overrides: Vec::new(),
        })
        .expect("fallback attempt is not blocked by the old preferred attempt");
    let waiter = opens.register(
        7,
        circuit_id,
        verifying_key("exit-key"),
        Vec::new(),
        None,
        crate::link::LinkToken::default(),
    );
    assert!(opens.resolve(
        7,
        circuit_id,
        &verifying_key("exit-key"),
        OpenResult::Acknowledged
    ));
    assert_eq!(waiter.await.unwrap(), OpenResult::Acknowledged);
    let lease = opens
        .commit_if_current(
            &attempt,
            chacha20poly1305::Key::from([7; 32]),
            vec![node("source"), node("exit")],
            1200,
        )
        .expect("current fallback candidate must commit");
    assert_eq!(lease.path, vec![node("source"), node("exit")]);
    assert_eq!(lease.link_instance, 7);
}

#[tokio::test]
async fn circuit_open_state_machine_covers_rebuild_migration_and_budget_edges() {
    let opens = CircuitOpenManager::default();
    assert_eq!(opens.config_generation(), 0);
    assert_eq!(opens.bump_config_generation(), 1);
    assert_eq!(opens.bump_config_generation(), 2);

    opens.request_rebuild("exit");
    assert!(opens.take_rebuild_request("exit"));
    assert!(!opens.take_rebuild_request("exit"));
    assert!(!opens.take_rebuild_request("unknown"));
    opens.request_ensure("exit");
    assert_eq!(opens.wait_for_ensure_requests().await, vec!["exit"]);

    let identity = crate::reconcile::CircuitIdentity {
        destination: "exit".into(),
        ordered_path: vec![node("source"), node("exit")],
        first_hop_link_instance: 31,
    };
    assert_eq!(opens.migration_snapshot("exit"), None);
    assert_eq!(
        opens
            .migration_readiness(
                "exit",
                &identity,
                true,
                std::time::Duration::from_secs(3600)
            )
            .map(|readiness| matches!(readiness, MigrationReadiness::PendingUntil(_))),
        Some(true)
    );
    assert!(opens.begin_migration("exit").is_some());
    opens.migration_error("exit", "replacement timed out");
    let (preferred, started, error) = opens.migration_snapshot("exit").unwrap();
    assert_eq!(preferred, identity);
    assert!(started.is_some());
    assert_eq!(error.as_deref(), Some("replacement timed out"));
    assert!(opens.migration_overdue("exit", std::time::Duration::ZERO));
    assert!(matches!(
        opens.migration_readiness("exit", &identity, true, std::time::Duration::ZERO),
        Some(MigrationReadiness::Ready)
    ));
    let replacement = crate::reconcile::CircuitIdentity {
        first_hop_link_instance: 32,
        ..identity.clone()
    };
    assert!(matches!(
        opens.migration_readiness(
            "exit",
            &replacement,
            true,
            std::time::Duration::from_secs(3600),
        ),
        Some(MigrationReadiness::PendingUntil(_))
    ));
    assert_eq!(
        opens.migration_readiness("exit", &replacement, false, std::time::Duration::ZERO),
        None
    );
    assert!(opens.begin_migration("exit").is_none());
    opens.clear_migration("exit");
    opens.reset_migration_readiness("exit");

    let revoked_identity = crate::reconcile::CircuitIdentity {
        destination: "revoked".into(),
        ..identity.clone()
    };
    opens.set_desired_guard("revoked", Some(revoked_identity.clone()), 2, true);
    assert!(opens.desired_is_hard_revoked("revoked"));
    let revoked = opens
        .begin_attempt(
            "revoked",
            CircuitId([61; 16]),
            revoked_identity.clone(),
            2,
            31,
        )
        .unwrap();
    assert!(matches!(
        opens.commit_if_current(
            &revoked,
            chacha20poly1305::Key::from([61; 32]),
            revoked_identity.ordered_path.clone(),
            1200,
        ),
        Err(CommitError::HardRevoked)
    ));

    let missing_identity = crate::reconcile::CircuitIdentity {
        destination: "missing".into(),
        ordered_path: vec![node("source"), node("missing")],
        first_hop_link_instance: 33,
    };
    let missing = opens
        .begin_attempt(
            "missing",
            CircuitId([62; 16]),
            missing_identity.clone(),
            2,
            33,
        )
        .unwrap();
    assert!(matches!(
        opens.commit_if_current(
            &missing,
            chacha20poly1305::Key::from([62; 32]),
            missing_identity.ordered_path.clone(),
            1200,
        ),
        Err(CommitError::StaleAttempt)
    ));

    let unauthorized_identity = crate::reconcile::CircuitIdentity {
        destination: "unauthorized".into(),
        ..identity.clone()
    };
    opens.set_desired_guard(
        "unauthorized",
        Some(unauthorized_identity.clone()),
        2,
        false,
    );
    let unauthorized = opens
        .begin_attempt(
            "unauthorized",
            CircuitId([63; 16]),
            unauthorized_identity.clone(),
            2,
            31,
        )
        .unwrap();
    assert!(matches!(
        opens.commit_if_current(
            &unauthorized,
            chacha20poly1305::Key::from([63; 32]),
            unauthorized_identity.ordered_path.clone(),
            1200,
        ),
        Err(CommitError::Unauthorized)
    ));

    let cancelled = opens
        .begin_attempt("cancelled", CircuitId([64; 16]), identity.clone(), 2, 31)
        .unwrap();
    opens.cancel_attempt(&cancelled);
    opens.cancel_attempt(&cancelled);
    assert!(opens.active_for_destination("cancelled").is_none());

    let active_id = CircuitId([65; 16]);
    opens.activate(
        "budget".into(),
        active_id,
        chacha20poly1305::Key::from([65; 32]),
        65,
        (vec![node("source"), node("exit")], 1500),
    );
    assert!(opens.active_for_destination("budget").is_some());
    assert!(opens.active_for("budget", 65).is_some());
    assert_eq!(opens.active_path_inner_mtu("budget", 65), Some(1500));
    assert_eq!(opens.active_circuits().len(), 1);
    assert!(!opens.update_active_budget("budget", 66, 1400, 1400));
    assert!(!opens.update_active_budget_for_lease(
        (
            "budget",
            CircuitId([66; 16]),
            &[node("source"), node("exit")],
            65
        ),
        1400,
        1400,
        CapacityVector::default(),
    ));
    assert!(opens.update_active_budget_for_lease(
        ("budget", active_id, &[node("source"), node("exit")], 65),
        1400,
        1400,
        CapacityVector {
            edges: vec![CapacityEdge {
                from: node("source"),
                to: node("exit"),
                capacity: 1300,
                generation: 1,
            }],
        },
    ));
    assert_eq!(opens.active_path_inner_mtu("budget", 65), Some(1300));
    assert!(!opens.update_active_budget_with_vector(
        "budget",
        65,
        1400,
        1400,
        CapacityVector {
            edges: vec![CapacityEdge {
                from: node("source"),
                to: node("other"),
                capacity: 1200,
                generation: 2,
            }],
        },
    ));
    assert_eq!(opens.update_active_link_capacity(66, 1200, 1), 0);
    assert_eq!(opens.update_active_link_capacity(65, 1200, 1), 0);
    assert_eq!(opens.update_active_link_capacity(65, 1400, 2), 1);
    assert_eq!(opens.update_active_link_capacity(65, 1400, 2), 0);
    assert_eq!(opens.update_active_link_capacity(65, 1300, 1), 0);
    assert_eq!(opens.active_path_inner_mtu("budget", 65), Some(1400));
    opens.deactivate("budget", active_id);
    assert!(opens.active_for_destination("budget").is_none());
}

#[tokio::test]
async fn circuit_open_commit_rejects_stale_and_merges_capacity_vectors() {
    let identity = crate::reconcile::CircuitIdentity {
        destination: "exit".into(),
        ordered_path: vec![node("source"), node("exit")],
        first_hop_link_instance: 70,
    };
    let path = identity.ordered_path.clone();
    let resolution =
        |capacity_vector: CapacityVector, verified_inner_mtu| crate::reconcile::DesiredResolution {
            generation: 1,
            config_generation: 0,
            path: Some(crate::reconcile::ResolvedPath {
                destination: "exit".into(),
                ordered_path: path.clone(),
                first_hop_link_instance: 70,
                candidate_rank: 0,
                verified_inner_mtu,
                capacity_vector,
                proof_valid_until: u64::MAX,
            }),
            availability: crate::reconcile::Availability::Ready,
            resolved_at: std::time::SystemTime::now(),
        };
    let edge = |capacity, generation| CapacityVector {
        edges: vec![CapacityEdge {
            from: node("source"),
            to: node("exit"),
            capacity,
            generation,
        }],
    };

    let opens = CircuitOpenManager::default();
    let nonexistent = OpenAttempt {
        destination: "never-created".into(),
        attempt_id: 1,
        circuit_id: CircuitId([70; 16]),
        identity: identity.clone(),
        config_generation: 0,
        link_instance: 70,
        capacity_vector: CapacityVector::default(),
        route_overrides: Vec::new(),
    };
    assert!(matches!(
        opens.commit_if_current(
            &nonexistent,
            chacha20poly1305::Key::from([70; 32]),
            path.clone(),
            1200,
        ),
        Err(CommitError::StaleAttempt)
    ));
    opens.set_desired_resolution("exit", resolution(CapacityVector::default(), 1200));
    let cancelled = opens
        .begin_attempt("exit", CircuitId([71; 16]), identity.clone(), 0, 70)
        .unwrap();
    opens.cancel_attempt(&cancelled);
    assert!(matches!(
        opens.commit_if_current(
            &cancelled,
            chacha20poly1305::Key::from([71; 32]),
            path.clone(),
            1200,
        ),
        Err(CommitError::StaleAttempt)
    ));

    let malformed = opens
        .begin_attempt_with_capacity(OpenAttemptInput {
            destination: "exit".into(),
            circuit_id: CircuitId([72; 16]),
            identity: identity.clone(),
            config_generation: 0,
            link_instance: 70,
            capacity_vector: CapacityVector {
                edges: vec![CapacityEdge {
                    from: node("wrong"),
                    to: node("exit"),
                    capacity: 1200,
                    generation: 1,
                }],
            },
            route_overrides: Vec::new(),
        })
        .unwrap();
    assert!(matches!(
        opens.commit_if_current(
            &malformed,
            chacha20poly1305::Key::from([72; 32]),
            path.clone(),
            1200,
        ),
        Err(CommitError::StaleAttempt)
    ));

    let attempt_only = opens
        .begin_attempt_with_capacity(OpenAttemptInput {
            destination: "exit".into(),
            circuit_id: CircuitId([73; 16]),
            identity: identity.clone(),
            config_generation: 0,
            link_instance: 70,
            capacity_vector: edge(1100, 1),
            route_overrides: Vec::new(),
        })
        .unwrap();
    assert!(matches!(
        opens.commit_if_current(
            &attempt_only,
            chacha20poly1305::Key::from([73; 32]),
            path.clone(),
            1200,
        ),
        Err(CommitError::Unauthorized)
    ));

    let guard_wins = CircuitOpenManager::default();
    guard_wins.set_desired_resolution("exit", resolution(edge(1200, 2), 1400));
    let attempt = guard_wins
        .begin_attempt_with_capacity(OpenAttemptInput {
            destination: "exit".into(),
            circuit_id: CircuitId([74; 16]),
            identity: identity.clone(),
            config_generation: 0,
            link_instance: 70,
            capacity_vector: edge(1000, 1),
            route_overrides: Vec::new(),
        })
        .unwrap();
    let waiter = guard_wins.register_for_attempt(
        &attempt,
        verifying_key("exit-key"),
        Vec::new(),
        crate::link::LinkToken::default(),
    );
    assert!(guard_wins.resolve(
        70,
        CircuitId([74; 16]),
        &verifying_key("exit-key"),
        OpenResult::Acknowledged
    ));
    waiter.await.unwrap();
    let lease = guard_wins
        .commit_if_current(
            &attempt,
            chacha20poly1305::Key::from([74; 32]),
            path.clone(),
            1500,
        )
        .unwrap();
    assert_eq!(lease.capacity_vector, edge(1200, 2));
    assert!(!guard_wins.update_active_budget_with_vector("exit", 70, 1400, 1400, edge(1300, 2)));

    let attempt_wins = CircuitOpenManager::default();
    attempt_wins.set_desired_resolution("exit", resolution(edge(1000, 1), 1400));
    let attempt = attempt_wins
        .begin_attempt_with_capacity(OpenAttemptInput {
            destination: "exit".into(),
            circuit_id: CircuitId([75; 16]),
            identity: identity.clone(),
            config_generation: 0,
            link_instance: 70,
            capacity_vector: edge(1300, 2),
            route_overrides: Vec::new(),
        })
        .unwrap();
    let waiter = attempt_wins.register_for_attempt(
        &attempt,
        verifying_key("exit-key"),
        Vec::new(),
        crate::link::LinkToken::default(),
    );
    assert!(attempt_wins.resolve(
        70,
        CircuitId([75; 16]),
        &verifying_key("exit-key"),
        OpenResult::Acknowledged
    ));
    waiter.await.unwrap();
    assert_eq!(
        attempt_wins
            .commit_if_current(
                &attempt,
                chacha20poly1305::Key::from([75; 32]),
                path.clone(),
                1500,
            )
            .unwrap()
            .capacity_vector,
        edge(1300, 2)
    );

    let conflict = CircuitOpenManager::default();
    conflict.set_desired_resolution("exit", resolution(edge(1200, 1), 1400));
    let attempt = conflict
        .begin_attempt_with_capacity(OpenAttemptInput {
            destination: "exit".into(),
            circuit_id: CircuitId([76; 16]),
            identity: identity.clone(),
            config_generation: 0,
            link_instance: 70,
            capacity_vector: edge(1300, 1),
            route_overrides: Vec::new(),
        })
        .unwrap();
    assert!(matches!(
        conflict.commit_if_current(
            &attempt,
            chacha20poly1305::Key::from([76; 32]),
            path.clone(),
            1200,
        ),
        Err(CommitError::StaleAttempt)
    ));

    let zero = CircuitOpenManager::default();
    zero.set_desired_resolution("exit", resolution(CapacityVector::default(), 0));
    let attempt = zero
        .begin_attempt("exit", CircuitId([77; 16]), identity.clone(), 0, 70)
        .unwrap();
    assert!(matches!(
        zero.commit_if_current(
            &attempt,
            chacha20poly1305::Key::from([77; 32]),
            path.clone(),
            1200,
        ),
        Err(CommitError::StaleAttempt)
    ));

    let replacement = CircuitOpenManager::default();
    replacement.set_desired_resolution("exit", resolution(CapacityVector::default(), 1200));
    let old_id = CircuitId([78; 16]);
    replacement.activate(
        "exit".into(),
        old_id,
        chacha20poly1305::Key::from([78; 32]),
        70,
        (vec![node("source"), node("exit")], 1200),
    );
    let attempt = replacement
        .begin_attempt("exit", CircuitId([79; 16]), identity.clone(), 0, 70)
        .unwrap();
    let old_gate = replacement.active_send_context("exit", 70).unwrap().1;
    let waiter = replacement.register_for_attempt(
        &attempt,
        verifying_key("exit-key"),
        Vec::new(),
        crate::link::LinkToken::default(),
    );
    assert!(replacement.resolve(
        70,
        CircuitId([79; 16]),
        &verifying_key("exit-key"),
        OpenResult::Acknowledged
    ));
    waiter.await.unwrap();
    replacement
        .commit_if_current(
            &attempt,
            chacha20poly1305::Key::from([79; 32]),
            vec![node("source"), node("exit")],
            1200,
        )
        .unwrap();
    assert!(!old_gate.load(Ordering::Acquire));

    let single = CircuitOpenManager::default();
    single.activate(
        "single".into(),
        CircuitId([80; 16]),
        chacha20poly1305::Key::from([80; 32]),
        80,
        (vec![node("source")], 1200),
    );
    assert_eq!(single.update_active_link_capacity(80, 1000, 1), 0);
}

#[tokio::test]
async fn only_one_open_worker_can_own_a_destination() {
    let opens = CircuitOpenManager::default();
    let claim = opens.claim_worker("exit").expect("first claim");
    assert!(opens.claim_worker("exit").is_none());
    drop(claim);
    assert!(opens.claim_worker("exit").is_some());
}
