/*
 * SPDX-FileCopyrightText: 2026 Copyright (c) Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License Version 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 */

use super::*;

fn locks_with_max_expiration(max_lock_expiration_secs: u64) -> Locks {
    Locks::new_with_config(cda_interfaces::lock_config::LockConfig {
        max_lock_expiration_secs,
        ..cda_interfaces::lock_config::LockConfig::default()
    })
}

/// [[ test~sovd-api-lock-max-expiration, A lock with a `lock_expiration` above the configured maximum is not created, test ]]
#[tokio::test]
async fn lock_creation_above_configured_maximum_is_rejected() {
    let locks = locks_with_max_expiration(60);
    let claims = TestSecurityPlugin.claims();
    let request = |lock_expiration| sovd_interfaces::locking::Request {
        lock_expiration,
        break_lock: false,
        x_sovd2uds_isexclusive: None,
        metadata: serde_json::Map::new(),
    };
    let acquire = |lock_expiration| {
        let request = request(lock_expiration);
        let locks = &locks;
        let claims = &claims;
        async move {
            locks
                .evaluate_acquisition(
                    LockScope::Ecu {
                        name: "ecu-a".to_owned(),
                    },
                    LockCoverage::new(["ecu-a".to_owned()]),
                    &request,
                    claims,
                )
                .await
                .map(|_| ())
        }
    };

    assert!(matches!(acquire(61).await, Err(ApiError::BadRequest(_))));
    assert!(acquire(60).await.is_ok());
}

/// [[ test~sovd-api-lock-max-expiration-extend, A lock is not extended beyond the configured maximum, test ]]
#[tokio::test]
async fn lock_extension_above_configured_maximum_is_rejected() {
    let locks = locks_with_max_expiration(60);
    // A renewal must not shorten the lock, so it starts below the maximum.
    let expires_soon = SystemTime::now()
        .checked_add(Duration::from_secs(10))
        .expect("Test expiration should be representable");
    locks
        .test_insert_active(
            test_lock("renewed")
                .owner("owner")
                .expires_at(expires_soon)
                .build(),
        )
        .await;
    let original = locks
        .core
        .read_store(|store| {
            store
                .state
                .active_by_id("renewed")
                .map(|lock| lock.expires_at)
        })
        .await;
    let owner = TestClaims {
        subject: "owner".to_owned(),
        attributes: serde_json::Map::new(),
    };
    let extend = |lock_expiration| {
        put_handler(
            LockUpdateContext {
                all_locks: &locks,
                scope: LockScope::Ecu {
                    name: "ecu-a".to_owned(),
                },
            },
            "renewed",
            &owner,
            sovd_interfaces::locking::UpdateRequest { lock_expiration },
            false,
        )
    };

    assert_eq!(extend(61).await.status(), StatusCode::BAD_REQUEST);
    let unchanged = locks
        .core
        .read_store(|store| {
            store
                .state
                .active_by_id("renewed")
                .map(|lock| lock.expires_at)
        })
        .await;
    assert_eq!(unchanged, original);

    assert_eq!(extend(60).await.status(), StatusCode::NO_CONTENT);
}

#[test]
fn oversized_lock_expiration_is_rejected_as_bad_request() {
    let request = sovd_interfaces::locking::Request {
        lock_expiration: 9_223_372_036_854_776,
        break_lock: false,
        x_sovd2uds_isexclusive: None,
        metadata: serde_json::Map::new(),
    };

    assert!(matches!(
        validated_expiration(&request),
        Err(ApiError::BadRequest(_))
    ));
}

/// The expiration is reported as RFC 3339 timestamp, so it is limited to year 9999
/// instead of being clamped.
#[test]
fn lock_expiration_is_limited_to_rfc3339_range() {
    let request = |lock_expiration| sovd_interfaces::locking::Request {
        lock_expiration,
        break_lock: false,
        x_sovd2uds_isexclusive: None,
        metadata: serde_json::Map::new(),
    };

    // About 7900 years from now.
    assert!(validated_expiration(&request(249_305_040_000)).is_ok());
    // About 8100 years from now.
    assert!(matches!(
        validated_expiration(&request(255_616_560_000)),
        Err(ApiError::BadRequest(_))
    ));
}

#[tokio::test]
async fn child_lock_created_under_owned_vehicle_has_parent() {
    let (mock_uds, ecu_name, locks, _, _) = super::cleanup::setup_ecu_lock_test();
    let vehicle = test_lock("vehicle").owner("test_user").vehicle().build();
    locks.test_insert_active(vehicle).await;

    let lock_id =
        super::cleanup::create_ecu_lock(&mock_uds, &locks, &ecu_name, Duration::from_secs(60))
            .await;

    let parent = locks
        .core
        .read_store(|store| {
            store
                .state
                .active_by_id(&lock_id)
                .and_then(|lock| lock.parent_vehicle_lock_id.clone())
        })
        .await;
    assert_eq!(parent.as_deref(), Some("vehicle"));
    let response = delete_handler(
        &locks,
        LockScope::Ecu { name: ecu_name },
        &lock_id,
        &TestSecurityPlugin.claims(),
        false,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn post_handler_commits_policy_preemption_end_to_end() {
    let policy = Arc::new(TestPolicy {
        decision: Some(LockPriorityDecision::Preempt {
            lock_ids: vec!["existing-lock".into()],
            broken_by: "priority-app".to_owned(),
        }),
        evaluations: StdMutex::new(Vec::new()),
    });
    let (uds, locks) =
        super::cleanup::setup_vehicle_lock_test_with_policy(Arc::<TestPolicy>::clone(&policy));
    let cleanup_count = Arc::new(AtomicUsize::new(0));
    insert_policy_test_lock(&locks, Arc::clone(&cleanup_count)).await;
    let claims = TestClaims {
        subject: "priority-client".to_owned(),
        attributes: serde_json::Map::new(),
    };
    let (acquisition, pending, request) = locks
        .evaluate_acquisition(
            LockScope::Vehicle,
            LockCoverage::vehicle(),
            &preemption_request(),
            &claims,
        )
        .await
        .expect("Policy preemption should be staged");

    let response = post_handler(
        &uds,
        LockContext {
            all_locks: &locks,
            acquisition,
            pending,
            coverage: LockCoverage::vehicle(),
        },
        request,
        "/sovd/v1/locks",
        false,
        Box::new(TestSecurityPlugin),
    )
    .await;

    assert_eq!(response.status(), StatusCode::CREATED);
    let location = response
        .headers()
        .get(axum::http::header::LOCATION)
        .expect("Created lock response should include Location")
        .to_str()
        .expect("Location should be a valid header value")
        .to_owned();
    let response: sovd_interfaces::locking::post_put::Response = axum_response_into(response)
        .await
        .expect("Created lock response should decode");
    assert_eq!(location, format!("/sovd/v1/locks/{}", response.id));
    assert!(response.x_sovd2uds_isexclusive);
    assert_eq!(cleanup_count.load(Ordering::SeqCst), 1);
    locks
        .core
        .read_store(|store| {
            assert!(store.state.active_by_id(&response.id).is_some());
            assert!(store.state.defunct_by_id("existing-lock").is_some());
        })
        .await;
}

#[tokio::test]
async fn same_owner_post_renewal_returns_ok_without_location() {
    let locks = Arc::new(Locks::new());
    let original_expiration = SystemTime::now()
        .checked_add(Duration::from_secs(300))
        .expect("Test expiration should be representable");
    locks
        .test_insert_active(
            test_lock("existing-lock")
                .expires_at(original_expiration)
                .build(),
        )
        .await;
    let claims = TestSecurityPlugin.claims();
    let request = sovd_interfaces::locking::Request {
        lock_expiration: 600,
        break_lock: false,
        x_sovd2uds_isexclusive: None,
        metadata: serde_json::Map::new(),
    };
    let (acquisition, pending, request) = locks
        .evaluate_acquisition(
            LockScope::Ecu {
                name: "ecu-a".to_owned(),
            },
            LockCoverage::new(["ecu-a".to_owned()]),
            &request,
            &claims,
        )
        .await
        .expect("Same-owner renewal should be accepted");
    let expected_expiration = request.expires_at;

    let response = post_handler(
        &MockUdsEcu::default(),
        LockContext {
            all_locks: &locks,
            acquisition,
            pending,
            coverage: LockCoverage::new(["ecu-a".to_owned()]),
        },
        request,
        "/sovd/v1/components/ecu-a/locks",
        false,
        Box::new(TestSecurityPlugin),
    )
    .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(axum::http::header::LOCATION)
            .is_none()
    );
    let response: sovd_interfaces::locking::post_put::Response = axum_response_into(response)
        .await
        .expect("Renewed lock response should decode");
    assert_eq!(response.id, "existing-lock");
    let expiration = locks
        .core
        .read_store(|store| {
            store
                .state
                .active_by_id("existing-lock")
                .map(|lock| lock.expires_at)
        })
        .await;
    assert_eq!(expiration, Some(expected_expiration));
}

#[tokio::test]
async fn same_owner_post_renewal_replaces_metadata_only_when_given() {
    let locks = Arc::new(Locks::new());
    let mut lock = test_lock("existing-lock").build();
    lock.metadata
        .insert("use_case".to_owned(), serde_json::json!("old"));
    locks.test_insert_active(lock).await;
    let claims = TestSecurityPlugin.claims();
    let scope = LockScope::Ecu {
        name: "ecu-a".to_owned(),
    };
    let coverage = LockCoverage::new(["ecu-a".to_owned()]);
    let renew = async |metadata: serde_json::Map<String, serde_json::Value>, expiration| {
        let request = sovd_interfaces::locking::Request {
            lock_expiration: expiration,
            break_lock: false,
            x_sovd2uds_isexclusive: None,
            metadata,
        };
        let (acquisition, pending, request) = locks
            .evaluate_acquisition(scope.clone(), coverage.clone(), &request, &claims)
            .await
            .expect("Same-owner renewal should be accepted");
        let response = post_handler(
            &MockUdsEcu::default(),
            LockContext {
                all_locks: &locks,
                acquisition,
                pending,
                coverage: coverage.clone(),
            },
            request,
            "/sovd/v1/components/ecu-a/locks",
            false,
            Box::new(TestSecurityPlugin),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        locks
            .core
            .read_store(|store| {
                store
                    .state
                    .active_by_id("existing-lock")
                    .map(|lock| lock.metadata.clone())
            })
            .await
            .expect("Lock should remain active")
    };

    let unchanged = renew(serde_json::Map::new(), 600).await;
    assert_eq!(unchanged.get("use_case"), Some(&serde_json::json!("old")));

    let new_metadata =
        serde_json::Map::from_iter([("use_case".to_owned(), serde_json::json!("new"))]);
    let replaced = renew(new_metadata.clone(), 900).await;
    assert_eq!(replaced, new_metadata);
}

/// POSTs a same-owner renewal of the `vehicle` lock carrying `use_case` and returns the
/// response status and the lock's metadata afterwards.
async fn renew_vehicle_lock_with_use_case(
    locks: &Arc<Locks>,
    use_case: &str,
) -> (StatusCode, serde_json::Map<String, serde_json::Value>) {
    let request = sovd_interfaces::locking::Request {
        lock_expiration: 600,
        break_lock: false,
        x_sovd2uds_isexclusive: None,
        metadata: serde_json::Map::from_iter([(
            "use_case".to_owned(),
            serde_json::json!(use_case),
        )]),
    };
    let status = match locks
        .evaluate_acquisition(
            LockScope::Vehicle,
            LockCoverage::vehicle(),
            &request,
            &TestSecurityPlugin.claims(),
        )
        .await
    {
        Ok((acquisition, pending, request)) => post_handler(
            &MockUdsEcu::default(),
            LockContext {
                all_locks: locks,
                acquisition,
                pending,
                coverage: LockCoverage::vehicle(),
            },
            request,
            "/sovd/v1/locks",
            false,
            Box::new(TestSecurityPlugin),
        )
        .await
        .status(),
        Err(error) => ErrorWrapper {
            error,
            include_schema: false,
        }
        .into_response()
        .status(),
    };
    let metadata = locks
        .core
        .read_store(|store| {
            store
                .state
                .active_by_id("vehicle")
                .map(|lock| lock.metadata.clone())
        })
        .await
        .expect("Lock should remain active");
    (status, metadata)
}

async fn vehicle_lock_with_use_case(policy: Arc<TestPolicy>) -> Arc<Locks> {
    let locks = Arc::new(Locks::new_with_policy(policy));
    let mut lock = test_lock("vehicle").vehicle().build();
    lock.metadata
        .insert("use_case".to_owned(), serde_json::json!("old"));
    locks.test_insert_active(lock).await;
    locks
}

#[tokio::test]
async fn vehicle_renewal_stores_metadata_after_policy_allows_it() {
    let policy = Arc::new(TestPolicy {
        decision: Some(LockPriorityDecision::Allow),
        evaluations: StdMutex::new(Vec::new()),
    });
    let locks = vehicle_lock_with_use_case(Arc::clone(&policy)).await;

    let (status, metadata) = renew_vehicle_lock_with_use_case(&locks, "new").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(metadata.get("use_case"), Some(&serde_json::json!("new")));
    let evaluations = policy
        .evaluations
        .lock()
        .expect("policy evaluation mutex poisoned");
    let evaluation = evaluations
        .first()
        .expect("vehicle renewal must be evaluated");
    assert_eq!(
        evaluation.operation,
        LockPriorityOperation::PostRenew {
            lock_id: "vehicle".into()
        }
    );
    assert_eq!(
        evaluation
            .active_locks
            .first()
            .and_then(|lock| lock.metadata.get("use_case")),
        Some(&serde_json::json!("old"))
    );
}

#[tokio::test]
async fn vehicle_renewal_keeps_metadata_when_policy_denies_it() {
    let policy = Arc::new(TestPolicy {
        decision: Some(LockPriorityDecision::Deny {
            reason: "Request has no matching priority entry".to_owned(),
            parameters: serde_json::Map::new(),
        }),
        evaluations: StdMutex::new(Vec::new()),
    });
    let locks = vehicle_lock_with_use_case(policy).await;

    let (status, metadata) = renew_vehicle_lock_with_use_case(&locks, "new").await;

    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(metadata.get("use_case"), Some(&serde_json::json!("old")));
}

/// Preempts `existing-lock` (owned by `existing-client`) with a vehicle lock of
/// `priority-client`, then releases the preemptor's lock. The defunct record is all that
/// remains of the preempted client's lock.
async fn preempt_existing_lock_and_release(locks: &Locks) -> String {
    let lock_id = insert_policy_test_lock(locks, Arc::new(AtomicUsize::new(0))).await;
    let claims = TestClaims {
        subject: "priority-client".to_owned(),
        attributes: serde_json::Map::new(),
    };
    let (acquisition, pending, _) = locks
        .evaluate_acquisition(
            LockScope::Vehicle,
            LockCoverage::vehicle(),
            &preemption_request(),
            &claims,
        )
        .await
        .expect("policy evaluation must succeed");
    let pending = pending.expect("preemption must be staged");
    let replacement = test_lock("replacement")
        .owner("priority-client")
        .vehicle()
        .build();
    commit_pending_preemption(acquisition, pending, replacement).await;
    let response = delete_handler(locks, LockScope::Vehicle, "replacement", &claims, false).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    lock_id
}

#[tokio::test]
async fn reacquired_vehicle_lock_supersedes_defunct_lock_and_unblocks_ecu_access() {
    let policy = Arc::new(TestPolicy {
        decision: Some(LockPriorityDecision::Preempt {
            lock_ids: vec!["existing-lock".into()],
            broken_by: "priority-app".to_owned(),
        }),
        evaluations: StdMutex::new(Vec::new()),
    });
    let (uds, locks) =
        super::cleanup::setup_vehicle_lock_test_with_policy(Arc::<TestPolicy>::clone(&policy));
    let defunct_id = preempt_existing_lock_and_release(&locks).await;
    let claims = TestClaims {
        subject: "existing-client".to_owned(),
        attributes: serde_json::Map::new(),
    };
    assert!(
        validate_ecu_read(&claims, "some-ecu", &locks, false)
            .await
            .is_err(),
        "defunct lock must block ECU communication before re-acquisition"
    );

    let request = sovd_interfaces::locking::Request {
        lock_expiration: 60,
        break_lock: false,
        x_sovd2uds_isexclusive: None,
        metadata: serde_json::Map::new(),
    };
    let (acquisition, pending, request) = locks
        .evaluate_acquisition(
            LockScope::Vehicle,
            LockCoverage::vehicle(),
            &request,
            &claims,
        )
        .await
        .expect("Uncontended re-acquisition should be accepted");
    let response = post_handler(
        &uds,
        LockContext {
            all_locks: &locks,
            acquisition,
            pending,
            coverage: LockCoverage::vehicle(),
        },
        request,
        "/sovd/v1/locks",
        false,
        Box::new(TestSecurityPlugin),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);

    locks
        .core
        .read_store(|store| assert!(store.state.defunct_by_id(&defunct_id).is_none()))
        .await;
    assert!(
        validate_ecu_read(&claims, "some-ecu", &locks, false)
            .await
            .is_ok(),
        "new vehicle lock must allow ECU reads"
    );
    assert!(
        validate_ecu_write(&claims, "some-ecu", &locks, false)
            .await
            .is_ok(),
        "new vehicle lock must allow ECU writes"
    );
    let response = get_handler(&locks, LockScope::Vehicle, &claims, false).await;
    let response: sovd_interfaces::locking::get::Response = axum_response_into(response)
        .await
        .expect("failed to extract lock list");
    assert_eq!(response.items.len(), 1);
    assert!(response.items.iter().all(|item| item.id != defunct_id));
    let new_id = response
        .items
        .first()
        .map(|item| item.id.clone())
        .expect("re-acquired lock must be listed");
    let response = delete_handler(&locks, LockScope::Vehicle, &new_id, &claims, false).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn ecu_lock_overlapping_defunct_vehicle_lock_is_rejected_until_acknowledged() {
    let locks = Locks::new_with_policy(Arc::new(TestPolicy {
        decision: Some(LockPriorityDecision::Preempt {
            lock_ids: vec!["existing-lock".into()],
            broken_by: "priority-app".to_owned(),
        }),
        evaluations: StdMutex::new(Vec::new()),
    }));
    let defunct_id = preempt_existing_lock_and_release(&locks).await;
    let claims = TestClaims {
        subject: "existing-client".to_owned(),
        attributes: serde_json::Map::new(),
    };
    let request = sovd_interfaces::locking::Request {
        lock_expiration: 60,
        break_lock: false,
        x_sovd2uds_isexclusive: None,
        metadata: serde_json::Map::new(),
    };
    let acquire_ecu_lock = || {
        locks.evaluate_acquisition(
            LockScope::Ecu {
                name: "some-ecu".to_owned(),
            },
            LockCoverage::new(["some-ecu".to_owned()]),
            &request,
            &claims,
        )
    };

    let Err(error) = acquire_ecu_lock().await else {
        panic!("ECU lock under a defunct vehicle lock must be rejected");
    };
    let response = ErrorWrapper {
        error,
        include_schema: false,
    }
    .into_response();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let error: sovd_interfaces::error::ApiErrorResponse<crate::sovd::error::VendorErrorCode> =
        axum_response_into(response)
            .await
            .expect("failed to extract broken-lock error");
    assert_eq!(
        error.error_code,
        sovd_interfaces::error::ErrorCode::LockBroken
    );
    let parameters = error.parameters.expect("broken-lock parameters must exist");
    assert_eq!(
        parameters.get("broken_by"),
        Some(&serde_json::json!("priority-app"))
    );
    assert_eq!(
        parameters.get("current_holder"),
        Some(&serde_json::json!("priority-client"))
    );
    locks
        .core
        .read_store(|store| assert!(store.state.defunct_by_id(&defunct_id).is_some()))
        .await;

    let response = delete_handler(&locks, LockScope::Vehicle, &defunct_id, &claims, false).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let Ok((acquisition, _, _)) = acquire_ecu_lock().await else {
        panic!("ECU lock must be accepted once the defunct lock is acknowledged");
    };
    acquisition.finish();
}

#[tokio::test]
async fn defunct_lock_remains_visible_and_reports_lock_broken() {
    let locks = Locks::new_with_policy(Arc::new(TestPolicy {
        decision: Some(LockPriorityDecision::Preempt {
            lock_ids: vec!["existing-lock".into()],
            broken_by: "priority-app".to_owned(),
        }),
        evaluations: StdMutex::new(Vec::new()),
    }));
    let lock_id = insert_policy_test_lock(&locks, Arc::new(AtomicUsize::new(0))).await;
    let request = sovd_interfaces::locking::Request {
        lock_expiration: 60,
        break_lock: true,
        x_sovd2uds_isexclusive: None,
        metadata: serde_json::Map::new(),
    };
    let claims = TestClaims {
        subject: "priority-client".to_owned(),
        attributes: serde_json::Map::new(),
    };
    let (acquisition, pending, _) = locks
        .evaluate_acquisition(
            LockScope::Vehicle,
            LockCoverage::default(),
            &request,
            &claims,
        )
        .await
        .expect("policy evaluation must succeed");
    let pending = pending.expect("preemption must be staged");
    let replacement = test_lock("replacement")
        .owner("priority-client")
        .vehicle()
        .build();
    commit_pending_preemption(acquisition, pending, replacement).await;

    let response = get_handler(
        &locks,
        LockScope::Vehicle,
        &TestClaims {
            subject: "existing-client".to_owned(),
            attributes: serde_json::Map::new(),
        },
        false,
    )
    .await;
    let response: sovd_interfaces::locking::get::Response = axum_response_into(response)
        .await
        .expect("failed to extract lock list");
    let defunct = response.items.first().expect("defunct lock must be listed");
    assert_eq!(defunct.id, lock_id);
    assert_eq!(
        defunct.x_sovd2uds_broken_by.as_deref(),
        Some("priority-app")
    );
    assert_eq!(
        defunct.x_sovd2uds_current_holder.as_deref(),
        Some("priority-client")
    );

    let response = validate_ecu_write(
        &TestClaims {
            subject: "existing-client".to_owned(),
            attributes: serde_json::Map::new(),
        },
        "some-ecu",
        &locks,
        false,
    )
    .await
    .expect_err("vehicle preemption must block ECU communication")
    .into_response();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let error: sovd_interfaces::error::ApiErrorResponse<crate::sovd::error::VendorErrorCode> =
        axum_response_into(response)
            .await
            .expect("failed to extract broken-lock error");
    assert_eq!(
        error.error_code,
        sovd_interfaces::error::ErrorCode::LockBroken
    );
    let parameters = error.parameters.expect("broken-lock parameters must exist");
    assert_eq!(
        parameters.get("broken_by"),
        Some(&serde_json::json!("priority-app"))
    );
}

#[tokio::test]
async fn defunct_put_validates_owner_before_reporting_broken_lock() {
    let locks = Locks::new();
    let preempted = test_lock("preempted").owner("old-owner").build();
    locks.test_insert_active(preempted).await;
    let replacement = test_lock("replacement").owner("new-owner").build();
    locks
        .test_mutate_store(|store| {
            store
                .state
                .commit_replacement(
                    &["preempted".into()],
                    replacement,
                    "priority-app",
                    SystemTime::now(),
                )
                .unwrap();
        })
        .await;

    let response = put_handler(
        LockUpdateContext {
            all_locks: &locks,
            scope: LockScope::Ecu {
                name: "ecu-a".to_owned(),
            },
        },
        "preempted",
        &TestClaims {
            subject: "unrelated-client".to_owned(),
            attributes: serde_json::Map::new(),
        },
        sovd_interfaces::locking::UpdateRequest {
            lock_expiration: 600,
        },
        false,
    )
    .await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let error: sovd_interfaces::error::ApiErrorResponse<crate::sovd::error::VendorErrorCode> =
        axum_response_into(response)
            .await
            .expect("Forbidden response should decode");
    assert_eq!(
        error.error_code,
        sovd_interfaces::error::ErrorCode::InsufficientAccessRights
    );
    assert!(error.parameters.is_none());
}

#[tokio::test]
async fn put_preserves_lock_identity_metadata_and_exclusivity() {
    let locks = Locks::new();
    let mut active = test_lock("renewed").owner("owner").exclusive(false).build();
    active
        .principal
        .claims
        .insert("role".to_owned(), serde_json::json!("diagnostic"));
    active
        .metadata
        .insert("vendor".to_owned(), serde_json::json!({"priority": 3}));
    let original = active.clone();
    locks.test_insert_active(active).await;

    let response = put_handler(
        LockUpdateContext {
            all_locks: &locks,
            scope: LockScope::Ecu {
                name: "ecu-a".to_owned(),
            },
        },
        "renewed",
        &TestClaims {
            subject: "owner".to_owned(),
            attributes: serde_json::Map::new(),
        },
        sovd_interfaces::locking::UpdateRequest {
            lock_expiration: 600,
        },
        false,
    )
    .await;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let renewed = locks
        .core
        .read_store(|store| store.state.active_by_id("renewed").cloned())
        .await
        .expect("Lock should remain active");
    assert_eq!(renewed.principal, original.principal);
    assert_eq!(renewed.metadata, original.metadata);
    assert_eq!(renewed.exclusive, original.exclusive);
    assert!(renewed.expires_at > original.expires_at);
}

#[tokio::test]
async fn get_handlers_hide_expired_defunct_records() {
    let locks = Locks::new();
    let preempted = test_lock("expired-preempted")
        .owner("old-owner")
        .expires_at(SystemTime::UNIX_EPOCH + Duration::from_secs(1))
        .build();
    locks.test_insert_active(preempted).await;
    let replacement = test_lock("replacement")
        .owner("new-owner")
        .expires_at(SystemTime::now() + Duration::from_secs(300))
        .build();
    locks
        .test_mutate_store(|store| {
            store
                .state
                .commit_replacement(
                    &["expired-preempted".into()],
                    replacement,
                    "priority-app",
                    SystemTime::UNIX_EPOCH,
                )
                .unwrap();
        })
        .await;

    let list = get_handler(
        &locks,
        LockScope::Ecu {
            name: "ecu-a".to_owned(),
        },
        &TestClaims {
            subject: "old-owner".to_owned(),
            attributes: serde_json::Map::new(),
        },
        false,
    )
    .await;
    let list: sovd_interfaces::locking::get::Response = axum_response_into(list)
        .await
        .expect("Lock list should decode");
    assert_eq!(list.items.len(), 1);
    assert_eq!(
        list.items.first().map(|lock| lock.id.as_str()),
        Some("replacement")
    );

    let expired_id = "expired-preempted".to_owned();
    let response = get_id_handler(
        &locks,
        LockScope::Ecu {
            name: "ecu-a".to_owned(),
        },
        &expired_id,
        &TestClaims {
            subject: "old-owner".to_owned(),
            attributes: serde_json::Map::new(),
        },
        false,
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn lock_get_responses_include_schema_when_requested() {
    let locks = Locks::new();
    insert_test_ecu_lock(&locks, "ecu-a").await;
    let claims = TestClaims {
        subject: "test_user".to_owned(),
        attributes: serde_json::Map::new(),
    };

    let list = get_handler(
        &locks,
        LockScope::Ecu {
            name: "ecu-a".to_owned(),
        },
        &claims,
        true,
    )
    .await;
    let list: sovd_interfaces::locking::get::Response = axum_response_into(list)
        .await
        .expect("Lock list should decode");
    assert!(list.schema.is_some());

    let details = get_id_handler(
        &locks,
        LockScope::Ecu {
            name: "ecu-a".to_owned(),
        },
        &"test-lock-id".to_owned(),
        &claims,
        true,
    )
    .await;
    let details: sovd_interfaces::locking::id::get::Response = axum_response_into(details)
        .await
        .expect("Lock details should decode");
    assert!(details.schema.is_some());
}

#[tokio::test]
async fn lock_errors_include_schema_when_requested() {
    let locks = Locks::new();
    let response = get_id_handler(
        &locks,
        LockScope::Ecu {
            name: "ecu-a".to_owned(),
        },
        &"missing".to_owned(),
        &TestClaims {
            subject: "test_user".to_owned(),
            attributes: serde_json::Map::new(),
        },
        true,
    )
    .await;
    let error: sovd_interfaces::error::ApiErrorResponse<crate::sovd::error::VendorErrorCode> =
        axum_response_into(response)
            .await
            .expect("Lock error should decode");
    assert!(error.schema.is_some());
}

#[tokio::test]
async fn lock_details_report_ownership_relative_to_requesting_client() {
    let locks = Locks::new();
    locks
        .test_insert_active(test_lock("active").owner("original-owner").build())
        .await;

    for (subject, expected_owned) in [("original-owner", true), ("other-client", false)] {
        let response = get_id_handler(
            &locks,
            LockScope::Ecu {
                name: "ecu-a".to_owned(),
            },
            &"active".to_owned(),
            &TestClaims {
                subject: subject.to_owned(),
                attributes: serde_json::Map::new(),
            },
            false,
        )
        .await;
        let details: sovd_interfaces::locking::id::get::Response = axum_response_into(response)
            .await
            .expect("Active lock details should decode");
        assert_eq!(details.owned, expected_owned);
    }
}

#[tokio::test]
async fn defunct_lock_details_remain_owned_by_original_client() {
    let locks = Locks::new();
    locks
        .test_insert_active(test_lock("preempted").owner("original-owner").build())
        .await;
    locks
        .test_mutate_store(|store| {
            store
                .state
                .commit_replacement(
                    &["preempted".into()],
                    test_lock("replacement").owner("replacement-owner").build(),
                    "priority-app",
                    SystemTime::now(),
                )
                .expect("Replacement should be committed");
        })
        .await;

    for (subject, expected_owned) in [("original-owner", true), ("replacement-owner", false)] {
        let response = get_id_handler(
            &locks,
            LockScope::Ecu {
                name: "ecu-a".to_owned(),
            },
            &"preempted".to_owned(),
            &TestClaims {
                subject: subject.to_owned(),
                attributes: serde_json::Map::new(),
            },
            false,
        )
        .await;
        let details: sovd_interfaces::locking::id::get::Response = axum_response_into(response)
            .await
            .expect("Defunct lock details should decode");
        assert_eq!(details.owned, expected_owned);
    }
}

#[test]
fn lock_create_response_includes_exclusivity_and_requested_schema() {
    let response = sovd_lock_response("lock-id", false, true);
    assert!(!response.x_sovd2uds_isexclusive);
    assert!(response.schema.is_some());
    assert!(sovd_lock_response("lock-id", true, false).schema.is_none());
}

/// [[ test~sovd-api-lock-acquisition-policy-handlers, ECU and functional group lock POST handlers enforce the acquisition policy, test ]]
mod acquisition_policy {
    use aide::UseApi;
    use axum::{
        Json,
        extract::{OriginalUri, Query, State},
        http::Uri,
        response::Response,
    };
    use axum_extra::extract::WithRejection;
    use cda_interfaces::lock_config::{LockAcquisitionPolicy, LockConfig};
    use cda_plugin_security::Secured;

    use super::*;
    use crate::sovd::{
        WebserverEcuState,
        functions::functional_groups::{
            locks::post as fg_post, tests::create_test_fg_state_with_locks,
        },
        lock_state,
        locks::handlers::ecu::post as ecu_post,
        tests::create_test_webserver_state,
    };

    fn vehicle_lock_required() -> Arc<Locks> {
        Arc::new(Locks::new_with_config(LockConfig {
            lock_acquisition_policy: LockAcquisitionPolicy::VehicleLockRequired,
            ..LockConfig::default()
        }))
    }

    fn lock_request() -> sovd_interfaces::locking::Request {
        sovd_interfaces::locking::Request {
            lock_expiration: 60,
            break_lock: false,
            x_sovd2uds_isexclusive: None,
            metadata: serde_json::Map::new(),
        }
    }

    async fn post_ecu_lock(uds: MockUdsEcu, ecu_name: &str, locks: &Arc<Locks>) -> Response {
        let state = WebserverEcuState {
            locks: Arc::clone(locks),
            ..create_test_webserver_state::<MockUdsEcu>(ecu_name.to_owned(), uds)
        };
        ecu_post(
            UseApi(
                Secured(Box::new(TestSecurityPlugin)),
                std::marker::PhantomData,
            ),
            State(state),
            Query(sovd_interfaces::IncludeSchemaQuery {
                include_schema: false,
            }),
            OriginalUri(Uri::from_static("/sovd/v1/components/test_ecu/locks")),
            WithRejection(Json(lock_request()), std::marker::PhantomData),
        )
        .await
        .into_response()
    }

    async fn post_fg_lock(uds: MockUdsEcu, fg_name: &str, locks: &Arc<Locks>) -> Response {
        fg_post(
            UseApi(
                Secured(Box::new(TestSecurityPlugin)),
                std::marker::PhantomData,
            ),
            State(create_test_fg_state_with_locks(
                uds,
                fg_name.to_owned(),
                Arc::clone(locks),
            )),
            Query(sovd_interfaces::IncludeSchemaQuery {
                include_schema: false,
            }),
            OriginalUri(Uri::from_static(
                "/sovd/v1/functions/functionalgroups/test_fg/locks",
            )),
            WithRejection(Json(lock_request()), std::marker::PhantomData),
        )
        .await
    }

    fn with_fg_coverage(mut uds: MockUdsEcu) -> MockUdsEcu {
        uds.expect_ecus_for_functional_group()
            .returning(|_, _| vec!["ecu1".to_owned(), "ecu2".to_owned()]);
        uds.expect_ensure_ecu_online()
            .returning(|_| Ok(cda_interfaces::mock::mock_ecu_state_online_variant_detected()));
        uds
    }

    async fn insert_vehicle_lock(locks: &Locks) {
        locks
            .test_insert_active(test_lock("vehicle").owner("test_user").vehicle().build())
            .await;
    }

    #[tokio::test]
    async fn ecu_lock_post_without_vehicle_lock_is_rejected() {
        let locks = vehicle_lock_required();
        let mut uds = MockUdsEcu::default();
        // A rejected lock must not cause ECU traffic.
        uds.expect_ensure_ecu_online().times(0);

        let response = post_ecu_lock(uds, "test_ecu", &locks).await;

        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(locks.open_locks().await, [] as [lock_state::ActiveLock; 0]);
    }

    #[tokio::test]
    async fn ecu_lock_post_with_vehicle_lock_is_created() {
        let (mut uds, ecu_name, _, _, _) = super::super::cleanup::setup_ecu_lock_test();
        uds.expect_ensure_ecu_online()
            .times(1)
            .returning(|_| Ok(cda_interfaces::mock::mock_ecu_state_online_variant_detected()));
        let locks = vehicle_lock_required();
        insert_vehicle_lock(&locks).await;

        let response = post_ecu_lock(uds, &ecu_name, &locks).await;

        assert_eq!(response.status(), StatusCode::CREATED);
        let lock: sovd_interfaces::locking::post_put::Response = axum_response_into(response)
            .await
            .expect("failed to extract response");
        let response = delete_handler(
            &locks,
            LockScope::Ecu { name: ecu_name },
            &lock.id,
            &TestSecurityPlugin.claims(),
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn functional_group_lock_post_without_vehicle_lock_is_rejected() {
        let locks = vehicle_lock_required();

        let response =
            post_fg_lock(with_fg_coverage(MockUdsEcu::default()), "test_fg", &locks).await;

        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(locks.open_locks().await, [] as [lock_state::ActiveLock; 0]);
    }

    #[tokio::test]
    async fn functional_group_lock_post_with_vehicle_lock_is_created() {
        let (uds, fg_name, _) = super::super::cleanup::setup_functional_group_lock_test();
        let locks = vehicle_lock_required();
        insert_vehicle_lock(&locks).await;

        let response = post_fg_lock(with_fg_coverage(uds), &fg_name, &locks).await;

        assert_eq!(response.status(), StatusCode::CREATED);
        let lock: sovd_interfaces::locking::post_put::Response = axum_response_into(response)
            .await
            .expect("failed to extract response");
        let response = delete_handler(
            &locks,
            LockScope::FunctionalGroup { name: fg_name },
            &lock.id,
            &TestSecurityPlugin.claims(),
            false,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    fn offline_state() -> cda_interfaces::EcuState {
        cda_interfaces::EcuState {
            connectivity: cda_interfaces::Connectivity::Offline,
            ..cda_interfaces::mock::mock_ecu_state_online_variant_detected()
        }
    }

    #[tokio::test]
    async fn ecu_lock_post_rejected_when_probe_finds_ecu_offline() {
        let mut uds = MockUdsEcu::default();
        uds.expect_ensure_ecu_online()
            .times(1)
            .returning(|_| Ok(offline_state()));
        let locks = vehicle_lock_required();
        insert_vehicle_lock(&locks).await;
        let open_before = locks.open_locks().await.len();

        let response = post_ecu_lock(uds, "test_ecu", &locks).await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(locks.open_locks().await.len(), open_before);
    }

    #[tokio::test]
    async fn functional_group_lock_post_rejected_when_all_ecus_offline() {
        let mut uds = MockUdsEcu::default();
        uds.expect_ecus_for_functional_group()
            .returning(|_, _| vec!["ecu1".to_owned(), "ecu2".to_owned()]);
        uds.expect_ensure_ecu_online()
            .times(2)
            .returning(|_| Ok(offline_state()));
        let locks = vehicle_lock_required();
        insert_vehicle_lock(&locks).await;
        let open_before = locks.open_locks().await.len();

        let response = post_fg_lock(uds, "test_fg", &locks).await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(locks.open_locks().await.len(), open_before);
    }

    #[tokio::test]
    async fn functional_group_lock_post_prefers_communication_not_ready() {
        let mut uds = MockUdsEcu::default();
        uds.expect_ecus_for_functional_group()
            .returning(|_, _| vec!["ecu1".to_owned(), "ecu2".to_owned()]);
        uds.expect_ensure_ecu_online().times(2).returning(|name| {
            if name == "ecu1" {
                Err(cda_interfaces::DiagServiceError::NotFound(
                    "ecu1".to_owned(),
                ))
            } else {
                Err(cda_interfaces::DiagServiceError::CommunicationNotReady {
                    message: "not ready".to_owned(),
                    retry_after: std::time::Duration::from_secs(3),
                })
            }
        });
        let locks = vehicle_lock_required();
        insert_vehicle_lock(&locks).await;

        let response = post_fg_lock(uds, "test_fg", &locks).await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            response
                .headers()
                .contains_key(axum::http::header::RETRY_AFTER)
        );
    }

    #[tokio::test]
    async fn functional_group_lock_post_created_when_one_ecu_online() {
        let (mut uds, fg_name, _) = super::super::cleanup::setup_functional_group_lock_test();
        uds.expect_ecus_for_functional_group()
            .returning(|_, _| vec!["ecu1".to_owned(), "ecu2".to_owned()]);
        uds.expect_ensure_ecu_online().times(2).returning(|name| {
            if name == "ecu1" {
                Ok(offline_state())
            } else {
                Ok(cda_interfaces::mock::mock_ecu_state_online_variant_detected())
            }
        });
        let locks = vehicle_lock_required();
        insert_vehicle_lock(&locks).await;

        let response = post_fg_lock(uds, &fg_name, &locks).await;

        assert_eq!(response.status(), StatusCode::CREATED);
    }
}
