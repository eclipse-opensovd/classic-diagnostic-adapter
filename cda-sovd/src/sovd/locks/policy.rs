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

use std::{option::Option, sync::Arc, time::SystemTime};

use cda_interfaces::{
    HashMap,
    lock_priority_api::{
        LockId, LockPrincipal, LockPriorityDecision, LockPriorityError, LockPriorityEvaluation,
        LockPriorityOperation, LockPriorityPolicy, LockRequest, LockScope, LockSnapshot,
    },
};
use cda_plugin_security::Claims;
use futures::FutureExt;
use tokio::sync::mpsc::Sender;
use uuid::Uuid;

use super::{
    ActiveLock, ApiError, LockCoverage, Locks, ScopeKey, scope_from_key, validated_expiration,
};
use crate::sovd::locks::{LifecycleDelivery, TransitionReservation};

pub(crate) struct PendingPreemption {
    pub(super) evaluation_id: String,
    pub(super) policy: Arc<dyn LockPriorityPolicy>,
    lifecycle_sender: Sender<LifecycleDelivery>,
    pub(super) root_lock_ids: Vec<LockId>,
    pub(super) broken_by: String,
    pub(super) broken_at: SystemTime,
    armed: bool,
}

struct PreemptionAbandonmentGuard {
    evaluation_id: String,
    policy: Arc<dyn LockPriorityPolicy>,
    lifecycle_sender: Sender<LifecycleDelivery>,
    armed: bool,
}

pub(crate) struct AcquisitionGuard {
    pub(super) reservation: TransitionReservation,
    pub(super) evaluation_id: Option<String>,
    pub(super) policy: Arc<dyn LockPriorityPolicy>,
    pub(super) renewal_metadata: Option<EvaluatedMetadata>,
}

/// Lock metadata the priority policy has accepted for replacing an existing lock's metadata.
///
/// It can only be created by [`Locks::evaluate_acquisition`], so metadata reaches a lock
/// only after the policy has seen it: every scope passes
/// [`LockPriorityPolicy::verify_metadata`], and a vehicle lock renewal is additionally
/// evaluated as [`LockPriorityOperation::PostRenew`], where the policy can compare it with
/// the renewed lock's current metadata. ECU and functional-group locks are never evaluated,
/// matching their acquisition (see `req~sovd-api-lock-priority`).
///
/// An empty request carries none, so a plain renewal keeps the lock's metadata instead of
/// dropping the vendor data the lock was acquired with.
#[derive(Debug)]
pub(crate) struct EvaluatedMetadata(serde_json::Map<String, serde_json::Value>);

impl EvaluatedMetadata {
    fn from_request(request: &LockRequest) -> Option<Self> {
        (!request.metadata.is_empty()).then(|| Self(request.metadata.clone()))
    }

    #[cfg(test)]
    pub(crate) fn for_test(metadata: serde_json::Map<String, serde_json::Value>) -> Self {
        Self(metadata)
    }

    pub(crate) fn as_map(&self) -> &serde_json::Map<String, serde_json::Value> {
        &self.0
    }

    pub(crate) fn into_inner(self) -> serde_json::Map<String, serde_json::Value> {
        self.0
    }
}

impl AcquisitionGuard {
    pub(crate) fn finish(self) {
        self.reservation.finish();
    }
}

impl PreemptionAbandonmentGuard {
    fn new(
        evaluation_id: &str,
        policy: Arc<dyn LockPriorityPolicy>,
        lifecycle_sender: Sender<LifecycleDelivery>,
    ) -> Self {
        Self {
            evaluation_id: evaluation_id.to_owned(),
            policy,
            lifecycle_sender,
            armed: true,
        }
    }

    fn evaluation_id(&self) -> &str {
        &self.evaluation_id
    }

    fn into_pending(mut self, root_lock_ids: Vec<LockId>, broken_by: String) -> PendingPreemption {
        self.armed = false;
        PendingPreemption {
            evaluation_id: self.evaluation_id.clone(),
            policy: Arc::clone(&self.policy),
            lifecycle_sender: self.lifecycle_sender.clone(),
            root_lock_ids,
            broken_by,
            broken_at: SystemTime::now(),
            armed: true,
        }
    }
}

impl Drop for PreemptionAbandonmentGuard {
    fn drop(&mut self) {
        if self.armed {
            enqueue_preemption_abandoned(
                &self.lifecycle_sender,
                Arc::clone(&self.policy),
                &self.evaluation_id,
                "Policy-approved preemption was discarded before staging",
            );
        }
    }
}

impl PendingPreemption {
    pub(super) fn rollback(mut self) {
        self.abandon("Lock acquisition failed after preemption was approved");
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }

    fn abandon(&mut self, reason: &str) {
        if !self.armed {
            return;
        }
        self.armed = false;
        enqueue_preemption_abandoned(
            &self.lifecycle_sender,
            Arc::clone(&self.policy),
            &self.evaluation_id,
            reason,
        );
    }
}

impl Drop for PendingPreemption {
    fn drop(&mut self) {
        self.abandon("Pending preemption dropped before commit");
    }
}

fn enqueue_preemption_abandoned(
    lifecycle_sender: &Sender<LifecycleDelivery>,
    policy: Arc<dyn LockPriorityPolicy>,
    evaluation_id: &str,
    reason: &str,
) {
    tracing::warn!(
        evaluation_id,
        reason,
        "Preemption transaction was abandoned"
    );
    super::enqueue_lock_event(
        lifecycle_sender,
        policy,
        cda_interfaces::lock_priority_api::LockLifecycleEvent::PreemptionAbandoned {
            evaluation_id: evaluation_id.to_owned(),
        },
    );
}

pub(crate) async fn rollback_preemption(pending: Option<PendingPreemption>, _locks: &Locks) {
    if let Some(pending) = pending {
        pending.rollback();
    }
}

impl Locks {
    #[allow(
        clippy::too_many_lines,
        reason = "Snapshot capture, external policy evaluation, stale-state detection, and retry \
                  must remain one visible transaction. Splitting them would obscure the \
                  consistency checks between phases"
    )]
    pub(crate) async fn evaluate_acquisition(
        &self,
        scope: LockScope,
        coverage: LockCoverage,
        request: &sovd_interfaces::locking::Request,
        claims: &impl Claims,
    ) -> Result<(AcquisitionGuard, Option<PendingPreemption>, LockRequest), ApiError> {
        self.ensure_lifecycle_worker().await;
        // The lock priority/preemption mechanism is applicable to vehicle locks only
        // (see req~sovd-api-lock-priority). ECU and functional-group lock acquisition
        // never invokes the plugin and can never be preemption candidates.
        let scope = scope_from_key(&ScopeKey::from(&scope));
        let is_vehicle_scope = matches!(scope, LockScope::Vehicle);
        let policy = Arc::clone(&self.priority_policy);
        self.check_max_expiration(request.lock_expiration)?;
        let validated = validated_expiration(request)?;
        let coverage = if is_vehicle_scope {
            LockCoverage::vehicle()
        } else {
            coverage
        };
        let policy_request = LockRequest {
            scope: scope.clone(),
            principal: LockPrincipal {
                subject: claims.sub().to_owned(),
                claims: claims.attributes(),
            },
            expires_at: validated.expires_at,
            break_lock: request.break_lock,
            exclusive: self
                .config
                .resolve_exclusivity(validated.requested_exclusive),
            metadata: validated.metadata,
        };
        self.verify_policy_metadata(&policy, &policy_request)
            .await?;
        if !is_vehicle_scope {
            let reservation = self.core.reserve_transition().await;
            // A vehicle lock covers every defunct lock, so only narrower scopes can
            // overlap one of the client's defunct locks without superseding it.
            let broken = {
                let store = reservation.write_store().await;
                store
                    .state
                    .uncovered_defunct(
                        claims.sub(),
                        &ScopeKey::from(&scope),
                        &coverage,
                        SystemTime::now(),
                    )
                    .map(|defunct| defunct.broken_error(store.state.current_holder(defunct)))
            };
            if let Some(error) = broken {
                reservation.finish();
                return Err(error);
            }
            return Ok((
                AcquisitionGuard {
                    reservation,
                    evaluation_id: None,
                    policy,
                    renewal_metadata: EvaluatedMetadata::from_request(&policy_request),
                },
                None,
                policy_request,
            ));
        }
        let mut stale_attempts = 0;
        loop {
            let (revision, generation, active_locks, candidates, operation) = self
                .core
                .read_store(|store| {
                    let state = &store.state;
                    let mut active_locks = state.active().map(active_snapshot).collect::<Vec<_>>();
                    sort_lock_snapshots(&mut active_locks);
                    let candidates = state
                        .active()
                        .filter(|lock| {
                            lock.parent_vehicle_lock_id.is_none()
                                && lock.principal.subject != policy_request.principal.subject
                                && (lock.scope == ScopeKey::Vehicle
                                    || lock.coverage.overlaps(&coverage))
                        })
                        .map(|lock| lock.id.clone())
                        .collect::<Vec<_>>();
                    let operation = state
                        .active_for_scope(&ScopeKey::from(&scope))
                        .filter(|lock| lock.principal.subject == policy_request.principal.subject)
                        .map_or(LockPriorityOperation::Acquire, |lock| {
                            LockPriorityOperation::PostRenew {
                                lock_id: lock.id.clone(),
                            }
                        });
                    (
                        state.revision(),
                        store.generation,
                        active_locks,
                        candidates,
                        operation,
                    )
                })
                .await;
            if candidates.is_empty() && matches!(&operation, LockPriorityOperation::Acquire) {
                let reservation = self.core.reserve_transition().await;
                let store = reservation.write_store().await;
                if store.state.revision() == revision && store.generation == generation {
                    drop(store);
                    return Ok((
                        AcquisitionGuard {
                            reservation,
                            evaluation_id: None,
                            policy,
                            renewal_metadata: None,
                        },
                        None,
                        policy_request,
                    ));
                }
                drop(store);
                reservation.finish();
                if stale_attempts < self.config.priority_policy_stale_retries {
                    stale_attempts = stale_attempts.saturating_add(1);
                    continue;
                }
                return Err(ApiError::Conflict(
                    "Lock state changed during priority evaluation".to_owned(),
                ));
            }
            let evaluation_id = Uuid::new_v4().to_string();
            let evaluation = LockPriorityEvaluation {
                evaluation_id: evaluation_id.clone(),
                operation: operation.clone(),
                request: policy_request.clone(),
                revision,
                captured_at: SystemTime::now(),
                active_locks,
                preemption_candidates: candidates.clone(),
            };
            let timeout = std::time::Duration::from_millis(self.config.priority_policy_timeout_ms);
            let decision = tokio::time::timeout(
                timeout,
                std::panic::AssertUnwindSafe(async { policy.evaluate(&evaluation).await })
                    .catch_unwind(),
            )
            .await
            .map_err(|_| ApiError::ServiceUnavailable {
                message: "Lock priority policy timed out".to_owned(),
                retry_after: None,
                error_code: sovd_interfaces::error::ErrorCode::SovdServerFailure,
                vendor_code: None,
            })?
            .map_err(|_| {
                tracing::error!(evaluation_id, "Lock priority policy panicked");
                ApiError::InternalServerError(Some("Lock priority policy panicked".to_owned()))
            })?
            .map_err(map_policy_error)?;
            let preemption_abandonment = matches!(&decision, LockPriorityDecision::Preempt { .. })
                .then(|| {
                    PreemptionAbandonmentGuard::new(
                        &evaluation_id,
                        Arc::clone(&policy),
                        self.lifecycle_sender.clone(),
                    )
                });

            if matches!(operation, LockPriorityOperation::PostRenew { .. })
                && matches!(&decision, LockPriorityDecision::Preempt { .. })
            {
                return Err(ApiError::Conflict(
                    "Lock policy cannot preempt locks during renewal".to_owned(),
                ));
            }

            let reservation = self.core.reserve_transition().await;
            let store = reservation.write_store().await;
            if store.state.revision() != revision || store.generation != generation {
                drop(store);
                reservation.finish();
                if stale_attempts < self.config.priority_policy_stale_retries {
                    stale_attempts = stale_attempts.saturating_add(1);
                    continue;
                }
                return Err(ApiError::Conflict(
                    "Lock state changed during priority evaluation".to_owned(),
                ));
            }
            drop(store);
            let guard = AcquisitionGuard {
                reservation,
                evaluation_id: Some(evaluation_id.clone()),
                policy: Arc::clone(&policy),
                renewal_metadata: matches!(operation, LockPriorityOperation::PostRenew { .. })
                    .then(|| EvaluatedMetadata::from_request(&policy_request))
                    .flatten(),
            };
            let result = self
                .apply_priority_decision(
                    decision,
                    request,
                    &candidates,
                    revision,
                    guard,
                    preemption_abandonment,
                )
                .await;
            let (guard, pending) = result?;
            return Ok((guard, pending, policy_request));
        }
    }

    async fn verify_policy_metadata(
        &self,
        policy: &Arc<dyn LockPriorityPolicy>,
        request: &LockRequest,
    ) -> Result<(), ApiError> {
        let timeout = std::time::Duration::from_millis(self.config.priority_policy_timeout_ms);
        tokio::time::timeout(
            timeout,
            std::panic::AssertUnwindSafe(policy.verify_metadata(request)).catch_unwind(),
        )
        .await
        .map_err(|_| ApiError::ServiceUnavailable {
            message: "Lock priority metadata verification timed out".to_owned(),
            retry_after: None,
            error_code: sovd_interfaces::error::ErrorCode::SovdServerFailure,
            vendor_code: None,
        })?
        .map_err(|_| {
            tracing::error!("Lock priority metadata verification panicked");
            ApiError::InternalServerError(Some(
                "Lock priority metadata verification panicked".to_owned(),
            ))
        })?
        .map_err(map_policy_error)
    }

    async fn apply_priority_decision(
        &self,
        decision: LockPriorityDecision,
        request: &sovd_interfaces::locking::Request,
        candidates: &[LockId],
        revision: u64,
        guard: AcquisitionGuard,
        preemption_abandonment: Option<PreemptionAbandonmentGuard>,
    ) -> Result<(AcquisitionGuard, Option<PendingPreemption>), ApiError> {
        match decision {
            LockPriorityDecision::Allow => Ok((guard, None)),
            LockPriorityDecision::Deny { reason, parameters } => {
                Err(ApiError::LockPriorityDenied {
                    message: reason,
                    parameters: parameters.into_iter().collect(),
                })
            }
            LockPriorityDecision::Preempt {
                lock_ids,
                broken_by,
            } => {
                let Some(preemption_abandonment) = preemption_abandonment else {
                    guard.finish();
                    return Err(ApiError::InternalServerError(Some(
                        "Preemption abandonment guard is missing".to_owned(),
                    )));
                };
                self.stage_preemption(
                    request,
                    candidates,
                    revision,
                    guard,
                    preemption_abandonment,
                    (lock_ids, broken_by),
                )
                .await
            }
        }
    }

    async fn stage_preemption(
        &self,
        request: &sovd_interfaces::locking::Request,
        candidates: &[LockId],
        revision: u64,
        guard: AcquisitionGuard,
        preemption_abandonment: PreemptionAbandonmentGuard,
        selection: (Vec<LockId>, String),
    ) -> Result<(AcquisitionGuard, Option<PendingPreemption>), ApiError> {
        let evaluation_id = preemption_abandonment.evaluation_id();
        let (lock_ids, broken_by) = selection;
        if let Err(error) =
            Self::validate_preemption_selection(request.break_lock, &lock_ids, candidates)
        {
            guard.finish();
            tracing::warn!(evaluation_id, "Policy selected an invalid preemption set");
            return Err(error);
        }
        let root_lock_ids = {
            let store = guard.reservation.write_store().await;
            let state = &store.state;
            if state.revision() != revision {
                drop(store);
                guard.finish();
                tracing::warn!(
                    evaluation_id,
                    "Lock state changed before preemption staging"
                );
                return Err(ApiError::Conflict(
                    "Lock state changed during priority evaluation".to_owned(),
                ));
            }
            let selected_ids: std::collections::HashSet<&str> =
                lock_ids.iter().map(LockId::as_str).collect();
            let root_lock_ids: Vec<LockId> = lock_ids
                .iter()
                .filter(|id| {
                    state
                        .active_by_id(id)
                        .and_then(|lock| lock.parent_vehicle_lock_id.as_deref())
                        .is_none_or(|parent| !selected_ids.contains(parent))
                })
                .cloned()
                .collect();
            root_lock_ids
        };
        let pending = preemption_abandonment.into_pending(root_lock_ids, broken_by);
        Ok((guard, Some(pending)))
    }

    pub(super) fn validate_preemption_selection(
        break_lock: bool,
        lock_ids: &[LockId],
        candidates: &[LockId],
    ) -> Result<(), ApiError> {
        if !break_lock {
            return Err(lock_priority_denied(
                "Lock preemption requires break_lock=true",
            ));
        }
        if lock_ids.is_empty() {
            return Err(lock_priority_denied(
                "Lock policy selected no locks to preempt",
            ));
        }
        let selected_ids: std::collections::HashSet<&str> =
            lock_ids.iter().map(LockId::as_str).collect();
        if selected_ids.len() != lock_ids.len() {
            return Err(lock_priority_denied(
                "Lock policy selected a lock more than once",
            ));
        }
        let candidate_ids: std::collections::HashSet<&str> =
            candidates.iter().map(LockId::as_str).collect();
        if lock_ids
            .iter()
            .any(|id| !candidate_ids.contains(id.as_str()))
        {
            return Err(lock_priority_denied(
                "Lock policy selected an invalid preemption candidate",
            ));
        }
        Ok(())
    }
}

fn lock_priority_denied(message: &str) -> ApiError {
    ApiError::LockPriorityDenied {
        message: message.to_owned(),
        parameters: HashMap::default(),
    }
}

fn map_policy_error(error: LockPriorityError) -> ApiError {
    match error {
        LockPriorityError::InvalidContext(message) => ApiError::BadRequest(message),
        LockPriorityError::Unavailable(message) => ApiError::ServiceUnavailable {
            message,
            retry_after: None,
            error_code: sovd_interfaces::error::ErrorCode::SovdServerFailure,
            vendor_code: None,
        },
        LockPriorityError::Internal(message) => ApiError::InternalServerError(Some(message)),
    }
}

fn scope_sort_key(scope: &LockScope) -> (u8, &str) {
    match scope {
        LockScope::Vehicle => (0, ""),
        LockScope::Ecu { name } => (1, name),
        LockScope::FunctionalGroup { name } => (2, name),
    }
}

pub(super) fn sort_lock_snapshots(snapshots: &mut [LockSnapshot]) {
    snapshots.sort_by(|left, right| {
        scope_sort_key(&left.scope)
            .cmp(&scope_sort_key(&right.scope))
            .then_with(|| left.id.cmp(&right.id))
    });
}

pub(super) fn active_snapshot(lock: &ActiveLock) -> LockSnapshot {
    LockSnapshot {
        id: lock.id.clone(),
        scope: scope_from_key(&lock.scope),
        principal: lock.principal.clone(),
        metadata: lock.metadata.clone(),
        exclusive: lock.exclusive,
        parent_vehicle_lock_id: lock.parent_vehicle_lock_id.clone(),
        expires_at: lock.expires_at,
    }
}
