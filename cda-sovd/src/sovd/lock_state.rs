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

//! Lock state machine.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::SystemTime,
};

use cda_interfaces::{
    TesterPresentType,
    lock_priority_api::{LockId, LockPrincipal, LockScope},
};
use serde_json::{Map, Value};

use super::locks::EvaluatedMetadata;

/// Canonical, case-insensitive lock scope key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ScopeKey {
    /// Whole vehicle.
    Vehicle,
    /// One ECU.
    Ecu(String),
    /// One functional group.
    FunctionalGroup(String),
}

impl std::fmt::Display for ScopeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Vehicle => f.write_str("vehicle"),
            Self::Ecu(name) => write!(f, "ecu:{name}"),
            Self::FunctionalGroup(name) => write!(f, "functional_group:{name}"),
        }
    }
}

impl From<&LockScope> for ScopeKey {
    fn from(scope: &LockScope) -> Self {
        match scope {
            LockScope::Vehicle => Self::Vehicle,
            LockScope::Ecu { name } => Self::Ecu(normalize_name(name)),
            LockScope::FunctionalGroup { name } => Self::FunctionalGroup(normalize_name(name)),
        }
    }
}

/// Diagnostic entities protected by a lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LockCoverage {
    /// Every diagnostic entity on the vehicle, including entities added later.
    Vehicle,
    /// One concrete set of ECUs.
    Ecus(BTreeSet<String>),
}

impl Default for LockCoverage {
    fn default() -> Self {
        Self::Ecus(BTreeSet::new())
    }
}

impl LockCoverage {
    /// Creates normalized coverage from ECU names.
    pub(super) fn new(ecu_names: impl IntoIterator<Item = String>) -> Self {
        Self::Ecus(
            ecu_names
                .into_iter()
                .map(|name| normalize_name(&name))
                .collect(),
        )
    }

    /// Creates whole-vehicle coverage.
    pub(super) const fn vehicle() -> Self {
        Self::Vehicle
    }

    /// Reports whether two lock scopes protect at least one common ECU.
    pub(super) fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Vehicle, _) | (_, Self::Vehicle) => true,
            (Self::Ecus(left), Self::Ecus(right)) => left.intersection(right).next().is_some(),
        }
    }

    /// Reports whether this lock covers the named ECU.
    pub(super) fn contains_ecu(&self, ecu_name: &str) -> bool {
        match self {
            Self::Vehicle => true,
            Self::Ecus(ecu_names) => ecu_names.contains(&normalize_name(ecu_name)),
        }
    }

    /// Reports whether this coverage contains all entities in another coverage.
    fn contains(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Vehicle, _) => true,
            (Self::Ecus(_), Self::Vehicle) => false,
            (Self::Ecus(left), Self::Ecus(right)) => right.is_subset(left),
        }
    }

    /// Returns deterministic concrete ECU coverage.
    pub(super) fn covered_ecus(&self) -> Vec<String> {
        match self {
            Self::Vehicle => Vec::new(),
            Self::Ecus(ecu_names) => ecu_names.iter().cloned().collect(),
        }
    }
}
/// Canonical active lock record.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ActiveLock {
    pub(super) id: LockId,
    pub(super) scope: ScopeKey,
    pub(super) coverage: LockCoverage,
    pub(super) principal: LockPrincipal,
    pub(super) metadata: Map<String, Value>,
    pub(super) exclusive: bool,
    pub(super) expires_at: SystemTime,
    pub(super) parent_vehicle_lock_id: Option<LockId>,
}

/// Historical lock record created by preemption.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct DefunctLock {
    pub(super) id: LockId,
    pub(super) scope: ScopeKey,
    pub(super) coverage: LockCoverage,
    pub(super) principal: LockPrincipal,
    pub(super) metadata: Map<String, Value>,
    pub(super) exclusive: bool,
    pub(super) original_expires_at: SystemTime,
    /// Informational wall-clock timestamp reported to clients, not used for scheduling.
    pub(super) broken_at: SystemTime,
    /// Identity of the original preemptor, as returned by the priority policy.
    pub(super) broken_by: String,
    pub(super) replacement_lock_id: LockId,
    pub(super) replacement_holder: String,
}

/// Outcome of starting active-lock expiration.
pub(super) enum ExpirationStart {
    /// Event referred to a removed lock.
    Stale,
    /// Event arrived before its deadline.
    NotDue(SystemTime),
    /// Lock tree was removed.
    Expired(Vec<ActiveLock>),
}

/// Invalid lock state transition.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub(super) enum StateError {
    #[error("Lock ID already exists: {0}")]
    DuplicateId(LockId),
    #[error("Lock scope is already active")]
    DuplicateScope,
    #[error("Active lock does not exist: {0}")]
    ActiveLockNotFound(LockId),
    #[error("Parent vehicle lock does not exist: {0}")]
    ParentNotFound(LockId),
    #[error("Parent lock is not a vehicle lock: {0}")]
    ParentNotVehicle(LockId),
    #[error("Replacement conflicts with an active scope")]
    ReplacementScopeConflict,
    #[error("Lock coverage conflicts with active lock: {0}")]
    CoverageConflict(LockId),
    #[error("State revision overflow")]
    RevisionOverflow,
    #[error("Lock has expired")]
    LockExpired,
    #[error("Lock renewal must extend the expiration deadline")]
    RenewalNotExtension,
    #[error("Lock state invariant violated: {0}")]
    Invariant(String),
}

/// Coherent active and defunct lock state.
#[derive(Clone, Debug, Default)]
pub(super) struct LockState {
    revision: u64,
    active_by_id: BTreeMap<LockId, ActiveLock>,
    active_by_scope: BTreeMap<ScopeKey, LockId>,
    defunct_by_id: BTreeMap<LockId, DefunctLock>,
    children_by_vehicle: BTreeMap<LockId, BTreeSet<LockId>>,
}

impl LockState {
    /// Current mutation revision.
    pub(super) fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns active records in deterministic ID order.
    pub(super) fn active(&self) -> impl Iterator<Item = &ActiveLock> {
        self.active_by_id.values()
    }

    /// Returns defunct records in deterministic ID order.
    pub(super) fn defunct(&self) -> impl Iterator<Item = &DefunctLock> {
        self.defunct_by_id.values()
    }

    /// Finds an active lock by canonical scope.
    pub(super) fn active_for_scope(&self, scope: &ScopeKey) -> Option<&ActiveLock> {
        self.active_by_scope
            .get(scope)
            .and_then(|id| self.active_by_id.get(id))
    }

    /// Finds an active lock by ID.
    pub(super) fn active_by_id(&self, lock_id: &str) -> Option<&ActiveLock> {
        self.active_by_id.get(lock_id)
    }

    /// Returns whether `lock` grants anything at `now`: it is not past its expiration and,
    /// for a child lock, neither is its vehicle parent. A lock past its expiration that
    /// the expiration task has not removed yet is not effective.
    pub(super) fn is_effective(&self, lock: &ActiveLock, now: SystemTime) -> bool {
        lock.expires_at > now
            && lock
                .parent_vehicle_lock_id
                .as_deref()
                .is_none_or(|parent_id| {
                    self.active_by_id(parent_id)
                        .is_some_and(|parent| parent.expires_at > now)
                })
    }

    /// Finds a defunct lock by ID.
    pub(super) fn defunct_by_id(&self, lock_id: &str) -> Option<&DefunctLock> {
        self.defunct_by_id.get(lock_id)
    }

    /// Narrow (ECU-scope) locks of the same client covered by a
    /// functional-group lock's coverage.
    ///
    /// Acquiring a functional-group lock permanently replaces the tester
    /// present of these ECU locks; releasing, expiring, or preempting the
    /// functional-group lock releases them too, so [`LockState::delete`],
    /// [`LockState::begin_expiration`], and [`LockState::commit_replacement`]
    /// all route through [`LockState::remove_active_tree_uncommitted`],
    /// which calls this for every functional-group root it removes.
    ///
    /// Returns an empty `Vec` for any other scope.
    pub(super) fn covered_narrow_locks(&self, broad: &ActiveLock) -> Vec<LockId> {
        let ScopeKey::FunctionalGroup(_) = &broad.scope else {
            return Vec::new();
        };
        self.active_by_id
            .values()
            .filter(|candidate| match &candidate.scope {
                ScopeKey::Ecu(ecu_name) => {
                    candidate.principal.subject == broad.principal.subject
                        && broad.coverage.contains_ecu(ecu_name)
                }
                ScopeKey::Vehicle | ScopeKey::FunctionalGroup(_) => false,
            })
            .map(|candidate| candidate.id.clone())
            .collect()
    }

    /// The active functional-group lock of `subject` that covers `ecu_name`,
    /// if any.
    ///
    /// An ECU lock created while the same client already holds such a lock
    /// must not start its own physical tester present: the functional-group
    /// lock already covers that ECU with functional tester present, and
    /// starting a physical task too would violate the one-task-per-ECU
    /// invariant.
    pub(super) fn covering_functional_group(
        &self,
        subject: &str,
        ecu_name: &str,
    ) -> Option<&ActiveLock> {
        self.active_by_id.values().find(|candidate| {
            matches!(candidate.scope, ScopeKey::FunctionalGroup(_))
                && candidate.principal.subject == subject
                && candidate.coverage.contains_ecu(ecu_name)
        })
    }

    /// The tester present a lock of `subject` on `scope` needs.
    ///
    /// A functional-group lock needs functional tester present for its group,
    /// a vehicle lock needs none. A component lock needs physical tester
    /// present for its ECU, unless a functional-group lock of the same client
    /// covers that ECU: that lock already sends functional tester present to
    /// it, and only one tester-present task may run per ECU.
    pub(super) fn tester_present_for(
        &self,
        subject: &str,
        scope: &ScopeKey,
    ) -> Option<TesterPresentType> {
        match scope {
            ScopeKey::Ecu(ecu_name) => self
                .covering_functional_group(subject, ecu_name)
                .is_none()
                .then(|| TesterPresentType::Ecu(ecu_name.clone())),
            ScopeKey::FunctionalGroup(group) => Some(TesterPresentType::Functional(group.clone())),
            ScopeKey::Vehicle => None,
        }
    }

    /// Whether an active lock still needs `type_`.
    ///
    /// A lock's cleanup runs after the state change that removed it, so after a
    /// preemption on the same scope the new lock is already active here: the
    /// cleanup then hands the tester present over instead of stopping it.
    pub(super) fn tester_present_needed(&self, type_: &TesterPresentType) -> bool {
        self.active().any(|lock| {
            self.tester_present_for(&lock.principal.subject, &lock.scope)
                .as_ref()
                == Some(type_)
        })
    }

    /// Inserts one active lock.
    pub(super) fn insert_active(&mut self, lock: ActiveLock) -> Result<(), StateError> {
        self.transaction(|state| state.insert_active_uncommitted(lock))
    }

    /// Inserts a vehicle lock and adopts existing locks owned by the same principal.
    pub(super) fn insert_vehicle(
        &mut self,
        lock: ActiveLock,
        child_ids: &[LockId],
    ) -> Result<(), StateError> {
        self.transaction(|state| {
            if lock.scope != ScopeKey::Vehicle || lock.parent_vehicle_lock_id.is_some() {
                return Err(StateError::Invariant(
                    "Vehicle insertion requires a root vehicle lock".to_owned(),
                ));
            }
            let children: BTreeSet<_> = child_ids.iter().cloned().collect();
            for child_id in &children {
                let child = state
                    .active_by_id
                    .get(child_id)
                    .ok_or_else(|| StateError::ActiveLockNotFound(child_id.clone()))?;
                if child.scope == ScopeKey::Vehicle || child.parent_vehicle_lock_id.is_some() {
                    return Err(StateError::Invariant(format!(
                        "Invalid vehicle child {child_id}"
                    )));
                }
            }
            let vehicle_id = lock.id.clone();
            state.insert_active_uncommitted(lock)?;
            for child_id in children {
                if let Some(child) = state.active_by_id.get_mut(&child_id) {
                    child.parent_vehicle_lock_id = Some(vehicle_id.clone());
                }
                state
                    .children_by_vehicle
                    .entry(vehicle_id.clone())
                    .or_default()
                    .insert(child_id);
            }
            Ok(())
        })
    }

    /// Renews an active lock by extending its expiration deadline.
    ///
    /// When `metadata` is given it replaces the lock's metadata.
    pub(super) fn renew(
        &mut self,
        lock_id: &str,
        expires_at: SystemTime,
        now: SystemTime,
        metadata: Option<EvaluatedMetadata>,
    ) -> Result<(), StateError> {
        self.transaction(|state| {
            let lock = state
                .active_by_id
                .get_mut(lock_id)
                .ok_or_else(|| StateError::ActiveLockNotFound(lock_id.into()))?;
            if lock.expires_at <= now {
                return Err(StateError::LockExpired);
            }
            if expires_at <= lock.expires_at {
                return Err(StateError::RenewalNotExtension);
            }
            lock.expires_at = expires_at;
            if let Some(metadata) = metadata {
                lock.metadata = metadata.into_inner();
            }
            Ok(())
        })
    }

    /// Removes a lock and vehicle descendants after voluntary deletion.
    pub(super) fn delete(&mut self, lock_id: &str) -> Result<Vec<ActiveLock>, StateError> {
        let mut removed = Vec::new();
        self.transaction(|state| {
            if !state.active_by_id.contains_key(lock_id) {
                return Err(StateError::ActiveLockNotFound(lock_id.into()));
            }
            removed = state.remove_active_tree_uncommitted(lock_id);
            Ok(())
        })?;
        Ok(removed)
    }

    /// Validates an expiration event and atomically removes its complete lock tree.
    pub(super) fn begin_expiration(
        &mut self,
        lock_id: &str,
        now: SystemTime,
    ) -> Result<ExpirationStart, StateError> {
        let Some(lock) = self.active_by_id.get(lock_id) else {
            return Ok(ExpirationStart::Stale);
        };
        if lock.expires_at > now {
            return Ok(ExpirationStart::NotDue(lock.expires_at));
        }
        self.delete(lock_id).map(ExpirationStart::Expired)
    }

    /// Atomically expands and preempts selected lock roots and inserts the replacement lock.
    pub(super) fn commit_replacement(
        &mut self,
        preempted_ids: &[LockId],
        replacement: ActiveLock,
        broken_by: &str,
        broken_at: SystemTime,
    ) -> Result<Vec<ActiveLock>, StateError> {
        let mut removed = Vec::new();
        self.transaction(|state| {
            let replacement_id = replacement.id.clone();
            let replacement_scope = replacement.scope.clone();
            let replacement_subject = replacement.principal.subject.clone();
            let preempted_roots: BTreeSet<_> = preempted_ids.iter().cloned().collect();
            let preempted = state.expand_active_trees(preempted_ids)?;
            if state.id_exists(&replacement.id) {
                return Err(StateError::DuplicateId(replacement.id.clone()));
            }
            if let Some(existing_id) = state.active_by_scope.get(&replacement.scope)
                && !preempted.contains(existing_id)
            {
                return Err(StateError::ReplacementScopeConflict);
            }

            for id in preempted_roots {
                let preempted_tree = state.remove_active_tree_uncommitted(&id);
                for lock in preempted_tree {
                    state.defunct_by_id.insert(
                        lock.id.clone(),
                        DefunctLock {
                            id: lock.id.clone(),
                            scope: lock.scope.clone(),
                            coverage: lock.coverage.clone(),
                            principal: lock.principal.clone(),
                            metadata: lock.metadata.clone(),
                            exclusive: lock.exclusive,
                            original_expires_at: lock.expires_at,
                            broken_at,
                            broken_by: broken_by.to_owned(),
                            replacement_lock_id: replacement.id.clone(),
                            replacement_holder: replacement.principal.subject.clone(),
                        },
                    );
                    removed.push(lock);
                }
            }
            state.insert_active_uncommitted(replacement)?;
            if replacement_scope == ScopeKey::Vehicle {
                let children = state
                    .active_by_id
                    .values()
                    .filter(|lock| {
                        lock.id != replacement_id
                            && lock.parent_vehicle_lock_id.is_none()
                            && lock.principal.subject == replacement_subject
                    })
                    .map(|lock| lock.id.clone())
                    .collect::<Vec<_>>();
                for child_id in children {
                    if let Some(child) = state.active_by_id.get_mut(&child_id) {
                        child.parent_vehicle_lock_id = Some(replacement_id.clone());
                    }
                    state
                        .children_by_vehicle
                        .entry(replacement_id.clone())
                        .or_default()
                        .insert(child_id);
                }
            }
            Ok(())
        })?;
        Ok(removed)
    }

    /// Removes an acknowledged defunct lock.
    pub(super) fn acknowledge_defunct(&mut self, lock_id: &str) -> Result<bool, StateError> {
        if self.remove_defunct_uncommitted(lock_id) {
            self.increment_revision()?;
            self.validate_invariants()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Removes all defunct locks whose original expiration has elapsed.
    pub(super) fn expire_defunct(&mut self, now: SystemTime) -> Result<Vec<LockId>, StateError> {
        let expired: Vec<LockId> = self
            .defunct_by_id
            .iter()
            .filter(|(_, lock)| lock.original_expires_at <= now)
            .map(|(id, _)| id.clone())
            .collect();
        if expired.is_empty() {
            return Ok(expired);
        }
        for id in &expired {
            self.remove_defunct_uncommitted(id);
        }
        self.increment_revision()?;
        self.validate_invariants()?;
        Ok(expired)
    }

    fn remove_defunct_uncommitted(&mut self, lock_id: &str) -> bool {
        let Some((replacement_id, replacement_holder)) =
            self.defunct_by_id.get(lock_id).map(|lock| {
                (
                    lock.replacement_lock_id.clone(),
                    lock.replacement_holder.clone(),
                )
            })
        else {
            return false;
        };
        for lock in self.defunct_by_id.values_mut() {
            if lock.replacement_lock_id.as_str() == lock_id {
                lock.replacement_lock_id.clone_from(&replacement_id);
                lock.replacement_holder.clone_from(&replacement_holder);
            }
        }
        self.defunct_by_id.remove(lock_id);
        true
    }

    /// Resolves the latest replacement holder, including after its lock was removed.
    pub(super) fn current_holder<'a>(&'a self, defunct: &'a DefunctLock) -> &'a str {
        let mut replacement_id = defunct.replacement_lock_id.as_str();
        let mut replacement_holder = defunct.replacement_holder.as_str();
        let mut visited = BTreeSet::new();
        while visited.insert(replacement_id) {
            if let Some(lock) = self.active_by_id.get(replacement_id) {
                return lock.principal.subject.as_str();
            }
            let Some(replacement) = self.defunct_by_id.get(replacement_id) else {
                return replacement_holder;
            };
            replacement_id = &replacement.replacement_lock_id;
            replacement_holder = &replacement.replacement_holder;
        }
        replacement_holder
    }

    /// Validates all indexes and parent relationships.
    pub(super) fn validate_invariants(&self) -> Result<(), StateError> {
        if self
            .active_by_id
            .keys()
            .any(|id| self.defunct_by_id.contains_key(id))
        {
            return Err(StateError::Invariant(
                "Active and defunct IDs overlap".to_owned(),
            ));
        }
        if self.active_by_scope.len() != self.active_by_id.len() {
            return Err(StateError::Invariant(
                "Active scope and ID indexes differ in size".to_owned(),
            ));
        }
        for (id, lock) in &self.active_by_id {
            if self.active_by_scope.get(&lock.scope) != Some(id) {
                return Err(StateError::Invariant(format!(
                    "Scope index does not reference lock {id}"
                )));
            }
            if let Some(parent_id) = &lock.parent_vehicle_lock_id {
                let parent = self.active_by_id.get(parent_id).ok_or_else(|| {
                    StateError::Invariant(format!("Missing parent {parent_id} for lock {id}"))
                })?;
                if parent.scope != ScopeKey::Vehicle {
                    return Err(StateError::Invariant(format!(
                        "Parent {parent_id} is not a vehicle lock"
                    )));
                }
                if parent.principal.subject != lock.principal.subject {
                    return Err(StateError::Invariant(format!(
                        "Child lock {id} owner differs from vehicle lock {parent_id}"
                    )));
                }
                if !parent.coverage.contains(&lock.coverage) {
                    return Err(StateError::Invariant(format!(
                        "Child lock {id} coverage is outside vehicle lock {parent_id}"
                    )));
                }
                if !self
                    .children_by_vehicle
                    .get(parent_id)
                    .is_some_and(|children| children.contains(id))
                {
                    return Err(StateError::Invariant(format!(
                        "Parent index does not contain child {id}"
                    )));
                }
            }
        }
        for (parent_id, children) in &self.children_by_vehicle {
            let parent = self.active_by_id.get(parent_id).ok_or_else(|| {
                StateError::Invariant(format!("Child index has missing parent {parent_id}"))
            })?;
            if parent.scope != ScopeKey::Vehicle {
                return Err(StateError::Invariant(format!(
                    "Child index parent {parent_id} is not a vehicle lock"
                )));
            }
            for child_id in children {
                if self
                    .active_by_id
                    .get(child_id)
                    .and_then(|child| child.parent_vehicle_lock_id.as_ref())
                    != Some(parent_id)
                {
                    return Err(StateError::Invariant(format!(
                        "Child {child_id} does not reference parent {parent_id}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn transaction<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<T, StateError>,
    ) -> Result<T, StateError> {
        let mut staged = self.clone();
        let output = operation(&mut staged)?;
        staged.increment_revision()?;
        staged.validate_invariants()?;
        *self = staged;
        Ok(output)
    }

    fn insert_active_uncommitted(&mut self, lock: ActiveLock) -> Result<(), StateError> {
        if self.id_exists(&lock.id) {
            return Err(StateError::DuplicateId(lock.id));
        }
        if self.active_by_scope.contains_key(&lock.scope) {
            return Err(StateError::DuplicateScope);
        }
        if let Some(parent_id) = &lock.parent_vehicle_lock_id {
            let parent = self
                .active_by_id
                .get(parent_id)
                .ok_or_else(|| StateError::ParentNotFound(parent_id.clone()))?;
            if parent.scope != ScopeKey::Vehicle {
                return Err(StateError::ParentNotVehicle(parent_id.clone()));
            }
            if parent.principal.subject != lock.principal.subject {
                return Err(StateError::Invariant(format!(
                    "Child lock {} owner differs from vehicle lock {parent_id}",
                    lock.id
                )));
            }
            if !parent.coverage.contains(&lock.coverage) {
                return Err(StateError::Invariant(format!(
                    "Child lock {} coverage is outside vehicle lock {parent_id}",
                    lock.id
                )));
            }
            self.children_by_vehicle
                .entry(parent_id.clone())
                .or_default()
                .insert(lock.id.clone());
        }
        if let Some(conflicting) = self.active_by_id.values().find(|active| {
            active.coverage.overlaps(&lock.coverage)
                && active.principal.subject != lock.principal.subject
                && lock.parent_vehicle_lock_id.as_ref() != Some(&active.id)
                && active.parent_vehicle_lock_id.as_ref() != Some(&lock.id)
                && lock.scope != ScopeKey::Vehicle
        }) {
            return Err(StateError::CoverageConflict(conflicting.id.clone()));
        }
        for superseded_id in self.superseded_defunct_ids(&lock) {
            self.remove_defunct_uncommitted(&superseded_id);
        }
        self.active_by_scope
            .insert(lock.scope.clone(), lock.id.clone());
        self.active_by_id.insert(lock.id.clone(), lock);
        Ok(())
    }

    /// Defunct locks of the same client that a newly acquired lock supersedes.
    ///
    /// A preempted lock is kept so its owner can learn who took over and
    /// whether that holder is still active. Once the same client holds a new
    /// lock that covers everything the defunct lock protected, that signal is
    /// obsolete and would only block the client's requests through the
    /// defunct-lock pre-check (see `validation::validate_defunct_lock`), so the
    /// new lock acknowledges it like a `DELETE` on the defunct lock would.
    /// A new lock that covers only part of a defunct lock must be rejected
    /// before it gets here (see [`LockState::uncovered_defunct`]).
    fn superseded_defunct_ids(&self, lock: &ActiveLock) -> Vec<LockId> {
        self.defunct_by_id
            .values()
            .filter(|defunct| {
                defunct.principal.subject == lock.principal.subject
                    && covers_defunct(&lock.scope, &lock.coverage, defunct)
            })
            .map(|defunct| defunct.id.clone())
            .collect()
    }

    /// An unexpired defunct lock of `subject` that a new lock on `scope` with
    /// `coverage` would overlap without covering it.
    ///
    /// Such a lock could not be used: the defunct-lock pre-check would reject
    /// all of its requests, and it would not supersede the defunct lock either.
    /// Its acquisition is therefore rejected with the defunct lock's
    /// `lock-broken` error until the client deletes the defunct lock or
    /// acquires a lock that covers it.
    pub(super) fn uncovered_defunct(
        &self,
        subject: &str,
        scope: &ScopeKey,
        coverage: &LockCoverage,
        now: SystemTime,
    ) -> Option<&DefunctLock> {
        self.defunct_by_id.values().find(|defunct| {
            defunct.principal.subject == subject
                && defunct.original_expires_at > now
                && (defunct.scope == ScopeKey::Vehicle
                    || defunct.scope == *scope
                    || defunct.coverage.overlaps(coverage))
                && !covers_defunct(scope, coverage, defunct)
        })
    }

    fn remove_active_tree_uncommitted(&mut self, lock_id: &str) -> Vec<ActiveLock> {
        let children = self.children_by_vehicle.remove(lock_id).unwrap_or_default();
        let mut removed: Vec<ActiveLock> = children
            .into_iter()
            .filter_map(|child_id| self.remove_active_uncommitted(&child_id))
            .collect();

        // A functional-group lock permanently replaces the tester present of
        // the same client's ECU locks it covers (`covered_narrow_locks`);
        // releasing it releases those ECU locks too, so each gets its own
        // cleanup instead of being left behind, claimed by a functional-group
        // lock that no longer exists. Cloned so the immutable borrow of
        // `active_by_id` ends before the removal calls below need `&mut self`.
        if let Some(root) = self.active_by_id.get(lock_id).cloned() {
            for covered_id in self.covered_narrow_locks(&root) {
                if let Some(lock) = self.remove_active_uncommitted(&covered_id) {
                    removed.push(lock);
                }
            }
        }

        if let Some(lock) = self.remove_active_uncommitted(lock_id) {
            removed.push(lock);
        }
        removed
    }

    fn expand_active_trees(&self, lock_ids: &[LockId]) -> Result<BTreeSet<LockId>, StateError> {
        let roots: BTreeSet<_> = lock_ids.iter().cloned().collect();
        let mut expanded = roots.clone();
        for id in &roots {
            let lock = self
                .active_by_id
                .get(id)
                .ok_or_else(|| StateError::ActiveLockNotFound(id.clone()))?;
            if let Some(children) = self.children_by_vehicle.get(id) {
                expanded.extend(children.iter().cloned());
            }
            expanded.extend(self.covered_narrow_locks(lock));
        }
        Ok(expanded)
    }

    fn remove_active_uncommitted(&mut self, lock_id: &str) -> Option<ActiveLock> {
        let lock = self.active_by_id.remove(lock_id)?;
        self.active_by_scope.remove(&lock.scope);
        if let Some(parent_id) = &lock.parent_vehicle_lock_id
            && let Some(children) = self.children_by_vehicle.get_mut(parent_id)
        {
            children.remove(lock_id);
            if children.is_empty() {
                self.children_by_vehicle.remove(parent_id);
            }
        }
        Some(lock)
    }

    fn id_exists(&self, lock_id: &str) -> bool {
        self.active_by_id.contains_key(lock_id) || self.defunct_by_id.contains_key(lock_id)
    }

    fn increment_revision(&mut self) -> Result<(), StateError> {
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or(StateError::RevisionOverflow)?;
        Ok(())
    }
}

fn normalize_name(name: &str) -> String {
    name.to_ascii_lowercase()
}

/// Whether a lock on `scope` with `coverage` protects everything `defunct` protected.
fn covers_defunct(scope: &ScopeKey, coverage: &LockCoverage, defunct: &DefunctLock) -> bool {
    *scope == ScopeKey::Vehicle || *scope == defunct.scope || coverage.contains(&defunct.coverage)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn principal(subject: &str) -> LockPrincipal {
        LockPrincipal {
            subject: subject.to_owned(),
            claims: Map::new(),
        }
    }

    fn active_lock(
        id: &str,
        scope: ScopeKey,
        coverage: &[&str],
        parent_vehicle_lock_id: Option<&str>,
    ) -> ActiveLock {
        ActiveLock {
            id: id.into(),
            scope,
            coverage: LockCoverage::new(coverage.iter().map(ToString::to_string)),
            principal: principal("owner"),
            metadata: Map::new(),
            exclusive: true,
            expires_at: SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(100))
                .expect("Test expiration should fit"),
            parent_vehicle_lock_id: parent_vehicle_lock_id.map(LockId::from),
        }
    }

    #[test]
    fn scope_and_coverage_are_case_insensitive() {
        let lower = ScopeKey::from(&LockScope::Ecu {
            name: "engine".to_owned(),
        });
        let upper = ScopeKey::from(&LockScope::Ecu {
            name: "ENGINE".to_owned(),
        });
        assert_eq!(lower, upper);
        assert!(
            LockCoverage::new(["Engine".to_owned()])
                .overlaps(&LockCoverage::new(["ENGINE".to_owned()]))
        );
    }

    #[test]
    fn vehicle_coverage_contains_and_overlaps_any_ecu_set() {
        let vehicle = LockCoverage::vehicle();
        let ecus = LockCoverage::new(["new-ecu".to_owned()]);

        assert!(vehicle.contains(&ecus));
        assert!(vehicle.contains_ecu("new-ecu"));
        assert!(vehicle.overlaps(&ecus));
        assert!(ecus.overlaps(&vehicle));
        assert!(!ecus.contains(&vehicle));
    }

    #[test]
    fn failed_insert_keeps_state_and_revision_unchanged() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "first",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Initial insertion should succeed");
        let before = state.clone();

        let error = state
            .insert_active(active_lock(
                "second",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect_err("Duplicate scope should fail");

        assert_eq!(error, StateError::DuplicateScope);
        assert_eq!(state.revision(), before.revision());
        assert_eq!(
            state.active().collect::<Vec<_>>(),
            before.active().collect::<Vec<_>>()
        );
    }

    #[test]
    fn overlapping_coverage_is_rejected_but_unrelated_coverage_is_allowed() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "engine",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Initial insertion should succeed");
        state
            .insert_active(active_lock(
                "body",
                ScopeKey::FunctionalGroup("body-group".to_owned()),
                &["body"],
                None,
            ))
            .expect("Unrelated coverage should succeed");
        let revision = state.revision();

        let mut powertrain = active_lock(
            "powertrain",
            ScopeKey::FunctionalGroup("powertrain".to_owned()),
            &["engine", "transmission"],
            None,
        );
        powertrain.principal = principal("other-owner");
        let error = state
            .insert_active(powertrain)
            .expect_err("Foreign overlapping coverage should fail");

        assert_eq!(error, StateError::CoverageConflict("engine".into()));
        assert_eq!(state.revision(), revision);
        assert_eq!(state.active().count(), 2);
    }

    #[test]
    fn same_owner_overlapping_coverage_is_allowed() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "engine",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Initial insertion should succeed");

        state
            .insert_active(active_lock(
                "powertrain",
                ScopeKey::FunctionalGroup("powertrain".to_owned()),
                &["engine", "transmission"],
                None,
            ))
            .expect("Same-owner overlapping coverage should succeed");

        assert_eq!(state.active().count(), 2);
    }

    #[test]
    fn covered_narrow_locks_includes_same_owner_ecu_lock_in_coverage() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "engine",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("ECU lock insertion should succeed");
        state
            .insert_active(active_lock(
                "powertrain",
                ScopeKey::FunctionalGroup("powertrain".to_owned()),
                &["engine", "transmission"],
                None,
            ))
            .expect("Functional-group lock insertion should succeed");

        let broad = state
            .active_by_id("powertrain")
            .expect("Functional-group lock should exist");
        assert_eq!(
            state.covered_narrow_locks(broad),
            vec![LockId::from("engine")]
        );
    }

    /// A component lock needs physical tester present for its ECU, unless a
    /// functional-group lock of the same client covers that ECU; a
    /// functional-group lock needs functional tester present; a vehicle lock
    /// needs none.
    #[test]
    fn tester_present_for_follows_scope_and_functional_group_coverage() {
        let mut state = LockState::default();
        let engine = ScopeKey::Ecu("engine".to_owned());
        assert_eq!(
            state.tester_present_for("owner", &engine),
            Some(TesterPresentType::Ecu("engine".to_owned()))
        );
        assert_eq!(state.tester_present_for("owner", &ScopeKey::Vehicle), None);

        state
            .insert_active(active_lock(
                "powertrain",
                ScopeKey::FunctionalGroup("powertrain".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Functional-group lock insertion should succeed");

        assert_eq!(state.tester_present_for("owner", &engine), None);
        assert_eq!(
            state.tester_present_for("other", &engine),
            Some(TesterPresentType::Ecu("engine".to_owned())),
            "another client's functional-group lock does not cover this lock"
        );
        assert_eq!(
            state.tester_present_for("owner", &ScopeKey::FunctionalGroup("powertrain".to_owned())),
            Some(TesterPresentType::Functional("powertrain".to_owned()))
        );
    }

    /// `tester_present_needed` reports a type only while an active lock still
    /// needs it, so a cleanup stops it once its lock was the last one.
    #[test]
    fn tester_present_needed_tracks_active_locks() {
        let mut state = LockState::default();
        let engine_tp = TesterPresentType::Ecu("engine".to_owned());
        assert!(!state.tester_present_needed(&engine_tp));

        state
            .insert_active(active_lock(
                "engine",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("ECU lock insertion should succeed");
        assert!(state.tester_present_needed(&engine_tp));
        assert!(!state.tester_present_needed(&TesterPresentType::Ecu("other".to_owned())));

        state
            .delete(&LockId::from("engine"))
            .expect("ECU lock deletion should succeed");
        assert!(!state.tester_present_needed(&engine_tp));
    }

    #[test]
    fn covered_narrow_locks_excludes_foreign_owner_and_uncovered_ecu() {
        // `powertrain` is built standalone, not inserted: the coverage-conflict
        // check in `insert_active_uncommitted` already rejects a
        // functional-group lock whose coverage overlaps a different owner's
        // ECU lock, so a foreign-owned "engine" lock under "powertrain" could
        // never coexist through normal insertion. `covered_narrow_locks` is
        // tested here as a defensive guard regardless.
        let mut foreign_engine = active_lock(
            "engine",
            ScopeKey::Ecu("engine".to_owned()),
            &["engine"],
            None,
        );
        foreign_engine.principal = principal("someone-else");
        let body = active_lock("body", ScopeKey::Ecu("body".to_owned()), &["body"], None);
        let powertrain = active_lock(
            "powertrain",
            ScopeKey::FunctionalGroup("powertrain".to_owned()),
            &["engine", "transmission"],
            None,
        );

        let mut state = LockState::default();
        state
            .active_by_scope
            .insert(foreign_engine.scope.clone(), foreign_engine.id.clone());
        state
            .active_by_id
            .insert(foreign_engine.id.clone(), foreign_engine);
        state
            .active_by_scope
            .insert(body.scope.clone(), body.id.clone());
        state.active_by_id.insert(body.id.clone(), body);

        // "engine" is covered but owned by a different client; "body" is the
        // same owner as "powertrain" but outside its coverage. Neither
        // qualifies.
        assert_eq!(
            state.covered_narrow_locks(&powertrain),
            [] as [cda_interfaces::lock_priority_api::LockId; 0]
        );
    }

    #[test]
    fn covered_narrow_locks_is_empty_for_non_functional_group_scope() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "engine",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("ECU lock insertion should succeed");

        let ecu_lock = state.active_by_id("engine").expect("ECU lock should exist");
        assert_eq!(
            state.covered_narrow_locks(ecu_lock),
            [] as [cda_interfaces::lock_priority_api::LockId; 0]
        );

        let vehicle = active_lock("vehicle-only", ScopeKey::Vehicle, &["engine"], None);
        assert_eq!(
            state.covered_narrow_locks(&vehicle),
            [] as [cda_interfaces::lock_priority_api::LockId; 0]
        );
    }

    #[test]
    fn covering_functional_group_finds_surviving_functional_group() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "engine",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("ECU lock insertion should succeed");
        state
            .insert_active(active_lock(
                "powertrain",
                ScopeKey::FunctionalGroup("powertrain".to_owned()),
                &["engine", "transmission"],
                None,
            ))
            .expect("Functional-group lock insertion should succeed");

        assert_eq!(
            state
                .covering_functional_group("owner", "engine")
                .map(|lock| lock.id.as_str()),
            Some("powertrain")
        );
    }

    #[test]
    fn covering_functional_group_returns_none_without_a_surviving_match() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "engine",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("ECU lock insertion should succeed");

        assert!(state.covering_functional_group("owner", "engine").is_none());
    }

    #[test]
    fn functional_delete_also_removes_same_owner_covered_ecu_lock() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "engine",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("ECU lock insertion should succeed");
        state
            .insert_active(active_lock(
                "powertrain",
                ScopeKey::FunctionalGroup("powertrain".to_owned()),
                &["engine", "transmission"],
                None,
            ))
            .expect("Functional-group lock insertion should succeed");

        let removed = state
            .delete("powertrain")
            .expect("Functional-group deletion should succeed");

        let removed_ids: BTreeSet<_> = removed.iter().map(|lock| lock.id.clone()).collect();
        assert_eq!(
            removed_ids,
            BTreeSet::from(["powertrain".into(), "engine".into()])
        );
        assert_eq!(state.active().count(), 0);
    }

    #[test]
    fn ecu_delete_alone_does_not_touch_a_surviving_covering_functional_group() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "engine",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("ECU lock insertion should succeed");
        state
            .insert_active(active_lock(
                "powertrain",
                ScopeKey::FunctionalGroup("powertrain".to_owned()),
                &["engine", "transmission"],
                None,
            ))
            .expect("Functional-group lock insertion should succeed");

        let removed = state
            .delete("engine")
            .expect("ECU-lock deletion should succeed");

        assert_eq!(
            removed
                .iter()
                .map(|lock| lock.id.clone())
                .collect::<Vec<_>>(),
            vec![LockId::from("engine")]
        );
        assert!(state.active_by_id("powertrain").is_some());
    }

    #[test]
    fn functional_preemption_also_marks_covered_ecu_lock_defunct() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "engine",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("ECU lock insertion should succeed");
        state
            .insert_active(active_lock(
                "powertrain",
                ScopeKey::FunctionalGroup("powertrain".to_owned()),
                &["engine", "transmission"],
                None,
            ))
            .expect("Functional-group lock insertion should succeed");

        let mut replacement = active_lock(
            "replacement",
            ScopeKey::FunctionalGroup("powertrain".to_owned()),
            &["engine", "transmission"],
            None,
        );
        replacement.principal = principal("new-owner");

        let removed = state
            .commit_replacement(
                &["powertrain".into()],
                replacement,
                "priority-app",
                SystemTime::UNIX_EPOCH,
            )
            .expect("Preemption should commit");

        let removed_ids: BTreeSet<_> = removed.iter().map(|lock| lock.id.clone()).collect();
        assert_eq!(
            removed_ids,
            BTreeSet::from(["powertrain".into(), "engine".into()])
        );
        assert_eq!(
            state
                .defunct()
                .map(|lock| lock.id.clone())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["powertrain".into(), "engine".into()])
        );
        assert_eq!(state.active().count(), 1);
        state
            .validate_invariants()
            .expect("State should remain valid");
    }

    #[test]
    fn renewal_defers_stale_timer_via_not_due() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "ecu",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Insertion should succeed");
        let now = SystemTime::now();
        let old_expires_at = now
            .checked_add(Duration::from_secs(100))
            .expect("Test expiration should fit");
        state
            .active_by_id
            .get_mut("ecu")
            .expect("Inserted lock should exist")
            .expires_at = old_expires_at;
        let expires_at = now
            .checked_add(Duration::from_secs(200))
            .expect("Test expiration should fit");

        state
            .renew("ecu", expires_at, now, None)
            .expect("Renewal should succeed");

        assert!(matches!(
            state
                .begin_expiration("ecu", old_expires_at)
                .expect("Stale timer should be deferred"),
            ExpirationStart::NotDue(returned) if returned == expires_at
        ));
        assert_eq!(state.active().count(), 1);
    }

    #[test]
    fn renewal_rejects_equal_or_shorter_deadline_without_mutation() {
        let mut state = LockState::default();
        let mut lock = active_lock("ecu", ScopeKey::Ecu("engine".to_owned()), &["engine"], None);
        let now = SystemTime::now();
        lock.expires_at = now
            .checked_add(Duration::from_secs(300))
            .expect("Test expiration should be representable");
        let equal_deadline = lock.expires_at;
        let shorter_deadline = lock
            .expires_at
            .checked_sub(Duration::from_secs(1))
            .expect("Test expiration should be representable");
        state.insert_active(lock).expect("Insertion should succeed");
        let before = state.clone();

        for expires_at in [equal_deadline, shorter_deadline] {
            assert_eq!(
                state.renew("ecu", expires_at, now, None),
                Err(StateError::RenewalNotExtension)
            );
            assert_eq!(state.revision(), before.revision());
            assert_eq!(state.active_by_id("ecu"), before.active_by_id("ecu"));
        }
    }

    #[test]
    fn renewal_distinguishes_expired_lock() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "ecu",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Insertion should succeed");

        assert_eq!(
            state.renew("ecu", SystemTime::now(), SystemTime::now(), None),
            Err(StateError::LockExpired)
        );
    }

    #[test]
    fn early_expiration_returns_deadline_for_rescheduling() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "ecu",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Insertion should succeed");
        let deadline = SystemTime::UNIX_EPOCH + Duration::from_secs(100);

        assert!(matches!(
            state
                .begin_expiration(
                    "ecu",
                    SystemTime::UNIX_EPOCH + Duration::from_secs(99)
                )
                .expect("Early expiration should be handled"),
            ExpirationStart::NotDue(returned) if returned == deadline
        ));
        assert!(state.active_by_id("ecu").is_some());
    }

    #[test]
    fn vehicle_delete_removes_children_in_one_revision() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "vehicle",
                ScopeKey::Vehicle,
                &["engine", "body"],
                None,
            ))
            .expect("Vehicle insertion should succeed");
        state
            .insert_active(active_lock(
                "ecu",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                Some("vehicle"),
            ))
            .expect("Child insertion should succeed");
        let revision = state.revision();

        let removed = state.delete("vehicle").expect("Delete should succeed");

        assert_eq!(removed.len(), 2);
        assert_eq!(state.revision(), revision + 1);
        assert_eq!(state.active().count(), 0);
        state.validate_invariants().expect("State should be valid");
    }

    #[test]
    fn preemption_is_atomic_and_current_holder_is_dynamic() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "old",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Initial insertion should succeed");
        let mut replacement =
            active_lock("new", ScopeKey::Ecu("engine".to_owned()), &["engine"], None);
        replacement.principal = principal("new-owner");

        state
            .commit_replacement(
                &["old".into()],
                replacement,
                "priority-app",
                SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_secs(10))
                    .expect("Test break time should fit"),
            )
            .expect("Preemption should commit");

        let defunct = state.defunct().next().expect("Defunct lock should exist");
        assert_eq!(state.current_holder(defunct), "new-owner");
        state
            .delete("new")
            .expect("Replacement delete should succeed");
        let defunct = state.defunct().next().expect("Defunct lock should remain");
        assert_eq!(state.current_holder(defunct), "new-owner");
    }

    #[test]
    fn invalid_preemption_rolls_back_every_change() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "old",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Initial insertion should succeed");
        let before = state.clone();

        let error = state
            .commit_replacement(
                &["old".into(), "missing".into()],
                active_lock("new", ScopeKey::Ecu("engine".to_owned()), &["engine"], None),
                "priority-app",
                SystemTime::UNIX_EPOCH,
            )
            .expect_err("Missing preempted lock should fail");

        assert_eq!(error, StateError::ActiveLockNotFound("missing".into()));
        assert_eq!(state.revision(), before.revision());
        assert_eq!(
            state.active().collect::<Vec<_>>(),
            before.active().collect::<Vec<_>>()
        );
        assert_eq!(state.defunct().count(), 0);
    }

    #[test]
    fn defunct_expiration_never_removes_active_replacement() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "old",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Initial insertion should succeed");
        let mut replacement =
            active_lock("new", ScopeKey::Ecu("engine".to_owned()), &["engine"], None);
        replacement.principal = principal("new-owner");
        state
            .commit_replacement(
                &["old".into()],
                replacement,
                "priority-app",
                SystemTime::UNIX_EPOCH,
            )
            .expect("Preemption should commit");

        let expired = state
            .expire_defunct(
                SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_secs(100))
                    .expect("Test expiration should fit"),
            )
            .expect("Defunct expiration should succeed");

        assert_eq!(expired, vec![LockId::from("old")]);
        assert_eq!(
            state
                .active()
                .map(|lock| lock.id.as_str())
                .collect::<Vec<_>>(),
            vec!["new"]
        );
    }

    #[test]
    fn vehicle_preemption_commits_root_and_descendants_once() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "z-vehicle",
                ScopeKey::Vehicle,
                &["engine", "body"],
                None,
            ))
            .expect("Vehicle insertion should succeed");
        state
            .insert_active(active_lock(
                "a-child",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                Some("z-vehicle"),
            ))
            .expect("Child insertion should succeed");
        let mut replacement =
            active_lock("replacement", ScopeKey::Vehicle, &["engine", "body"], None);
        replacement.principal = principal("new-owner");

        let removed = state
            .commit_replacement(
                &["z-vehicle".into()],
                replacement,
                "new-owner",
                SystemTime::now(),
            )
            .expect("Vehicle root preemption should commit");

        assert_eq!(removed.len(), 2);
        assert_eq!(state.defunct().count(), 2);
        assert_eq!(state.active().count(), 1);
        state
            .validate_invariants()
            .expect("State should remain valid");
    }

    #[test]
    fn defunct_lock_can_be_acknowledged() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "old",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Initial insertion should succeed");
        let mut replacement =
            active_lock("new", ScopeKey::Ecu("engine".to_owned()), &["engine"], None);
        replacement.principal = principal("new-owner");
        state
            .commit_replacement(
                &["old".into()],
                replacement,
                "priority-app",
                SystemTime::UNIX_EPOCH,
            )
            .expect("Preemption should commit");

        assert!(
            state
                .acknowledge_defunct("old")
                .expect("Acknowledgement should succeed")
        );
        assert!(
            !state
                .acknowledge_defunct("old")
                .expect("Repeated acknowledgement should be a no-op")
        );
        assert_eq!(state.defunct().count(), 0);
    }

    fn vehicle_lock(id: &str) -> ActiveLock {
        ActiveLock {
            coverage: LockCoverage::vehicle(),
            ..active_lock(id, ScopeKey::Vehicle, &[], None)
        }
    }

    /// Test time `seconds` after the epoch; [`active_lock`] expires at 100 seconds.
    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .expect("Test time should fit")
    }

    /// Preempts `owner`'s vehicle lock `preempted_id` with a lock of `preemptor`, then
    /// releases the preemptor's lock so only the defunct record remains.
    fn preempt_and_release(state: &mut LockState, preempted_id: &str, preemptor: &str) {
        let mut replacement = vehicle_lock("preemptor");
        replacement.principal = principal(preemptor);
        state
            .commit_replacement(
                &[preempted_id.into()],
                replacement,
                preemptor,
                SystemTime::UNIX_EPOCH,
            )
            .expect("Preemption should commit");
        state
            .delete("preemptor")
            .expect("Preemptor release should succeed");
        assert!(state.defunct_by_id(preempted_id).is_some());
    }

    #[test]
    fn new_vehicle_lock_supersedes_same_owner_defunct_lock() {
        let mut state = LockState::default();
        state
            .insert_active(vehicle_lock("old"))
            .expect("Initial insertion should succeed");
        preempt_and_release(&mut state, "old", "other-client");

        state
            .insert_vehicle(vehicle_lock("new"), &[])
            .expect("Re-acquisition should succeed");

        assert!(state.defunct_by_id("old").is_none());
        assert_eq!(state.defunct().count(), 0);
        assert!(state.active_by_id("new").is_some());
    }

    #[test]
    fn new_lock_supersedes_only_covered_defunct_locks() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "engine-old",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Engine insertion should succeed");
        state
            .insert_active(active_lock(
                "body-old",
                ScopeKey::Ecu("body".to_owned()),
                &["body"],
                None,
            ))
            .expect("Body insertion should succeed");
        let mut vehicle = vehicle_lock("foreign-vehicle");
        vehicle.principal = principal("other-client");
        state
            .commit_replacement(
                &["engine-old".into(), "body-old".into()],
                vehicle,
                "other-client",
                SystemTime::UNIX_EPOCH,
            )
            .expect("Preemption should commit");
        state
            .delete("foreign-vehicle")
            .expect("Preemptor release should succeed");
        assert_eq!(state.defunct().count(), 2);

        state
            .insert_active(active_lock(
                "engine-new",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Engine re-acquisition should succeed");

        assert!(state.defunct_by_id("engine-old").is_none());
        assert!(state.defunct_by_id("body-old").is_some());
    }

    #[test]
    fn new_ecu_lock_keeps_same_owner_defunct_vehicle_lock() {
        let mut state = LockState::default();
        state
            .insert_active(vehicle_lock("vehicle-old"))
            .expect("Initial insertion should succeed");
        preempt_and_release(&mut state, "vehicle-old", "other-client");
        let engine_scope = ScopeKey::Ecu("engine".to_owned());
        let engine_coverage = LockCoverage::new(["engine".to_owned()]);

        assert_eq!(
            state
                .uncovered_defunct("owner", &engine_scope, &engine_coverage, at(50))
                .map(|defunct| defunct.id.as_str()),
            Some("vehicle-old")
        );
        state
            .insert_active(active_lock("engine", engine_scope, &["engine"], None))
            .expect("State insertion does not check defunct locks");

        assert!(state.defunct_by_id("vehicle-old").is_some());
    }

    #[test]
    fn functional_group_lock_supersedes_covered_defunct_ecu_lock() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "engine-old",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Initial insertion should succeed");
        preempt_and_release(&mut state, "engine-old", "other-client");
        let powertrain_scope = ScopeKey::FunctionalGroup("powertrain".to_owned());
        let powertrain_coverage =
            LockCoverage::new(["engine".to_owned(), "transmission".to_owned()]);

        assert!(
            state
                .uncovered_defunct("owner", &powertrain_scope, &powertrain_coverage, at(50))
                .is_none()
        );
        state
            .insert_active(active_lock(
                "powertrain",
                powertrain_scope,
                &["engine", "transmission"],
                None,
            ))
            .expect("Functional-group acquisition should succeed");

        assert!(state.defunct_by_id("engine-old").is_none());
    }

    #[test]
    fn uncovered_defunct_reports_only_partially_covered_same_owner_locks() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "powertrain-old",
                ScopeKey::FunctionalGroup("powertrain".to_owned()),
                &["engine", "transmission"],
                None,
            ))
            .expect("Initial insertion should succeed");
        preempt_and_release(&mut state, "powertrain-old", "other-client");
        let uncovered = |subject: &str, scope: ScopeKey, coverage: &[&str], now: SystemTime| {
            state
                .uncovered_defunct(
                    subject,
                    &scope,
                    &LockCoverage::new(coverage.iter().map(ToString::to_string)),
                    now,
                )
                .map(|defunct| defunct.id.to_string())
        };
        let functional = |name: &str| ScopeKey::FunctionalGroup(name.to_owned());
        let ecu = |name: &str| ScopeKey::Ecu(name.to_owned());

        assert_eq!(
            uncovered("owner", ecu("engine"), &["engine"], at(50)).as_deref(),
            Some("powertrain-old")
        );
        assert_eq!(
            uncovered(
                "owner",
                functional("chassis"),
                &["transmission", "brakes"],
                at(50)
            )
            .as_deref(),
            Some("powertrain-old")
        );
        assert!(
            uncovered(
                "owner",
                functional("drive"),
                &["engine", "transmission", "brakes"],
                at(50)
            )
            .is_none()
        );
        assert!(uncovered("owner", functional("powertrain"), &["engine"], at(50)).is_none());
        assert!(uncovered("owner", ScopeKey::Vehicle, &[], at(50)).is_none());
        assert!(uncovered("owner", ecu("body"), &["body"], at(50)).is_none());
        assert!(uncovered("other-client", ecu("engine"), &["engine"], at(50)).is_none());
        assert!(uncovered("owner", ecu("engine"), &["engine"], at(200)).is_none());
    }

    #[test]
    fn new_lock_keeps_other_owners_defunct_locks() {
        let mut state = LockState::default();
        let mut foreign = vehicle_lock("foreign-old");
        foreign.principal = principal("other-client");
        state
            .insert_active(foreign)
            .expect("Initial insertion should succeed");
        preempt_and_release(&mut state, "foreign-old", "third-client");

        state
            .insert_vehicle(vehicle_lock("new"), &[])
            .expect("Acquisition should succeed");

        assert!(state.defunct_by_id("foreign-old").is_some());
    }

    #[test]
    fn replacement_supersedes_preemptors_own_defunct_lock_but_not_the_preempted_one() {
        let mut state = LockState::default();
        state
            .insert_active(vehicle_lock("old"))
            .expect("Initial insertion should succeed");
        preempt_and_release(&mut state, "old", "other-client");
        let mut foreign = vehicle_lock("foreign");
        foreign.principal = principal("other-client");
        state
            .insert_active(foreign)
            .expect("Foreign insertion should succeed");

        state
            .commit_replacement(
                &["foreign".into()],
                vehicle_lock("new"),
                "owner",
                SystemTime::UNIX_EPOCH,
            )
            .expect("Preemption should commit");

        assert!(state.defunct_by_id("old").is_none());
        let foreign = state
            .defunct_by_id("foreign")
            .expect("Preempted foreign lock should be defunct");
        assert_eq!(state.current_holder(foreign), "owner");
    }

    #[test]
    fn renewal_replaces_metadata_only_when_given() {
        let mut state = LockState::default();
        let mut lock = active_lock("ecu", ScopeKey::Ecu("engine".to_owned()), &["engine"], None);
        lock.metadata
            .insert("use_case".to_owned(), Value::from("old"));
        state.insert_active(lock).expect("Insertion should succeed");
        let now = SystemTime::UNIX_EPOCH;
        let later = |seconds: u64| {
            now.checked_add(Duration::from_secs(seconds))
                .expect("Test expiration should fit")
        };

        state
            .renew("ecu", later(200), now, None)
            .expect("Renewal should succeed");
        assert_eq!(
            state
                .active_by_id("ecu")
                .and_then(|lock| lock.metadata.get("use_case")),
            Some(&Value::from("old"))
        );

        let new_metadata = Map::from_iter([("use_case".to_owned(), Value::from("new"))]);
        state
            .renew(
                "ecu",
                later(300),
                now,
                Some(EvaluatedMetadata::for_test(new_metadata.clone())),
            )
            .expect("Renewal should succeed");
        assert_eq!(
            state.active_by_id("ecu").map(|lock| &lock.metadata),
            Some(&new_metadata)
        );
    }

    #[test]
    fn current_holder_follows_preemption_chain() {
        let mut state = LockState::default();
        state
            .insert_active(active_lock(
                "first",
                ScopeKey::Ecu("engine".to_owned()),
                &["engine"],
                None,
            ))
            .expect("Initial insertion should succeed");
        let mut second = active_lock(
            "second",
            ScopeKey::Ecu("engine".to_owned()),
            &["engine"],
            None,
        );
        second.principal = principal("second-owner");
        state
            .commit_replacement(
                &["first".into()],
                second,
                "second-owner",
                SystemTime::UNIX_EPOCH,
            )
            .expect("First preemption should commit");
        let mut third = active_lock(
            "third",
            ScopeKey::Ecu("engine".to_owned()),
            &["engine"],
            None,
        );
        third.principal = principal("third-owner");
        state
            .commit_replacement(
                &["second".into()],
                third,
                "third-owner",
                SystemTime::UNIX_EPOCH,
            )
            .expect("Second preemption should commit");

        let first = state
            .defunct()
            .find(|lock| lock.id.as_str() == "first")
            .expect("First defunct lock should remain");
        assert_eq!(state.current_holder(first), "third-owner");

        state
            .acknowledge_defunct("second")
            .expect("Intermediate acknowledgement should succeed");
        let first = state
            .defunct()
            .find(|lock| lock.id.as_str() == "first")
            .expect("First defunct lock should remain");
        assert_eq!(state.current_holder(first), "third-owner");
    }
}
