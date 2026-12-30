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

use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{Arc, RwLock as StdRwLock},
    time::Duration,
};

pub mod request_guard;

use aide::{
    UseApi,
    axum::{
        ApiRouter as Router,
        routing::{self, get_with},
    },
    transform::TransformOperation,
};
use async_trait::async_trait;
use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header::RETRY_AFTER},
    middleware,
    response::{IntoResponse, Response},
};
use axum_extra::extract::WithRejection;
use cda_interfaces::{
    Connectivity, FunctionalDescriptionConfig, HashMap, HashMapExtensions as _, SchemaProvider,
    UdsEcu, VariantState,
    communication_control::{
        ActivationCause, CommunicationAccess, CommunicationGuard, DoipConnect,
    },
    datatypes::ComponentsConfig,
    diagservices::{FieldParseError, UdsPayloadData},
    mdd_chunks::EmbeddedFilesProvider,
    runtime_update_api::LockStateProvider,
    util::std_ext::lock_write,
};
use cda_plugin_security::{SecurityPluginLoader, security_plugin_middleware};
use error::{ApiError, api_error_from_diag_response};
use http::header;
use indexmap::IndexMap;
pub use locks::Locks;
use schemars::Schema;
use sovd_interfaces::{
    IncludeSchemaQuery, Resource,
    common::modes as mode_ids,
    components::{ComponentsResponse, ecu as sovd_ecu},
    error::DataError,
};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::{
    VendorErrorCode,
    dynamic_router::{ApiRoutes, FinishedDocs, ResourceCatalog, Routes},
    external_base::ExternalBase,
    openapi,
    sovd::components::ecu::{
        configurations, data, data_categories, faults, genericservice, modes, operations, status,
        x_single_ecu_jobs, x_sovd2uds_bulk_data, x_sovd2uds_download,
    },
};

pub(crate) mod apps;
pub(crate) mod binary_encoding;
pub(crate) mod components;
pub(crate) mod docs;
pub(crate) mod error;
pub(crate) mod functions;
mod lock_state;
pub(crate) mod locks;
pub(crate) mod vehicle;

trait IntoSovd {
    type SovdType;
    fn into_sovd(self) -> Self::SovdType;
}

trait IntoSovdWithSchema {
    type SovdType;
    fn into_sovd_with_schema(self, include_schema: bool) -> Result<Self::SovdType, ApiError>;
}

impl IntoSovd for cda_interfaces::EcuState {
    type SovdType = sovd_ecu::State;

    fn into_sovd(self) -> Self::SovdType {
        match (&self.connectivity, &self.variant_state) {
            (_, VariantState::Duplicate) => sovd_ecu::State::Duplicate,
            // AssumedOnline is internal-only and reported like Online; `last_seen`
            // tells clients how current that is.
            (Connectivity::Online | Connectivity::AssumedOnline, VariantState::Detected { .. }) => {
                sovd_ecu::State::Online
            }
            (Connectivity::Online | Connectivity::AssumedOnline, VariantState::NotDetected) => {
                sovd_ecu::State::NoVariantDetected
            }
            (Connectivity::Online | Connectivity::AssumedOnline, VariantState::NotTested) => {
                sovd_ecu::State::NotTested
            }
            (Connectivity::Offline, VariantState::NotTested) => sovd_ecu::State::Offline,
            (Connectivity::Offline, VariantState::Detected { .. } | VariantState::NotDetected) => {
                sovd_ecu::State::Disconnected
            }
        }
    }
}

/// Synchronous lock for short execution-map operations so reservation cleanup can run in `Drop`.
/// Lock guards must never be held across an `.await`.
pub(crate) type ExecutionLock<E> = StdRwLock<HashMap<String, IndexMap<Uuid, E>>>;

#[derive(Clone)]
pub(crate) struct WebserverEcuState<T: UdsEcu + Clone> {
    // Shared, as axum clones the state for every request.
    ecu_name: Arc<str>,
    // Internal path of the ECU below the API base, the root of every link of the ECU.
    ecu_path: Arc<str>,
    uds: T,
    locks: Arc<Locks>,
    // Map of Execution Id -> ComParamMap
    comparam_executions: Arc<RwLock<IndexMap<Uuid, ComparamExecution>>>,
    communication_access: Arc<dyn CommunicationAccess>,
    // Map of Service Name -> (Execution Id -> ServiceExecution) for ECU routine operations
    pub(crate) service_executions: Arc<ExecutionLock<ServiceExecution>>,
    flash_data: Arc<RwLock<sovd_interfaces::sovd2uds::FileList>>,
    flash_functional_class_default: Arc<str>,
}

pub(crate) fn with_retry_after(mut response: Response, retry_after: Option<Duration>) -> Response {
    if let Some(retry_after) = retry_after {
        let seconds = retry_after.as_secs();
        let value = HeaderValue::try_from(seconds.to_string())
            .expect("numeric Retry-After value is always valid");
        response.headers_mut().insert(RETRY_AFTER, value);
    }
    response
}

/// Acquires a communication lease or starts authorized on-demand activation before
/// returning a retryable SOVD error.
/// [[ dimpl~deferred-sovd-admission, Deferred diagnostic request admission, dimpl ]]
pub(crate) fn acquire_communication_activity(
    communication_access: &dyn CommunicationAccess,
) -> Result<CommunicationGuard, ApiError> {
    match communication_access.acquire() {
        Ok(activity) => Ok(activity),
        Err(error) => {
            communication_access.request_activate(ActivationCause::DiagnosticRequest);
            Err(ApiError::from_communication_error(
                error,
                communication_access.retry_after(),
            ))
        }
    }
}

/// Shared behavior for execution-state types (`ServiceExecution` for single-ECU
/// operations, `FgServiceExecution` for functional-group operations).
pub(crate) trait ExecutionStatus {
    fn execution_status(&self) -> &sovd_ecu::operations::ExecutionStatus;
    /// Returns `true` if an HTTP handler currently has exclusive processing access to this
    /// execution. Used to avoid sending multiple UDS requests simultaneously for the same
    /// execution.
    fn is_in_flight(&self) -> bool;
    /// Sets whether an HTTP handler currently has exclusive processing access to this execution.
    /// This is independent of the diagnostic execution status.
    fn set_in_flight(&mut self, in_flight: bool);
    /// Should return `false` if an execution was created as a placeholder,
    /// but not finalized.
    fn is_created(&self) -> bool;
    fn set_created(&mut self, created: bool);
    /// Creates a placeholder entry used to reserve a slot in the executions map
    /// before the UDS command is sent.
    fn placeholder(communication_guard: CommunicationGuard) -> Self
    where
        Self: Sized;
}

/// Rolls back a newly inserted execution unless it is committed as asynchronous.
/// The execution entry owns the communication lease; rollback releases it by removing the entry.
pub(crate) struct ExecutionReservation<E> {
    executions: Arc<ExecutionLock<E>>,
    service: String,
    exec_id: Uuid,
    state: ReservationState,
}

#[derive(PartialEq)]
enum ReservationState {
    Pending,
    Committed,
}

impl<E> ExecutionReservation<E> {
    fn new(executions: Arc<ExecutionLock<E>>, service: String, exec_id: Uuid) -> Self {
        Self {
            executions,
            service,
            exec_id,
            state: ReservationState::Pending,
        }
    }

    /// Commits the reserved entry as a persistent asynchronous execution.
    ///
    /// The entry already owns the communication lease. While the reservation is pending, its
    /// `Drop` removes that entry as a rollback. Committing disables only that rollback; the entry
    /// remains stored and releases its lease automatically when it is completed or removed.
    pub(crate) fn commit_async(mut self, update_fn: impl FnOnce(&mut E)) -> Uuid
    where
        E: ExecutionStatus,
    {
        finalize_execution(&self.executions, &self.service, &self.exec_id, update_fn);
        self.state = ReservationState::Committed;
        self.exec_id
    }
}

impl<E> Drop for ExecutionReservation<E> {
    fn drop(&mut self) {
        if self.state == ReservationState::Pending {
            remove_reserved_execution(&self.executions, &self.service, &self.exec_id);
        }
    }
}

/// Owns a communication-use slot; dropping it releases that slot.
struct ExecutionLease {
    _guard: CommunicationGuard,
}

impl std::fmt::Debug for ExecutionLease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ExecutionLease")
    }
}

pub(crate) struct ComparamExecution {
    execution: sovd_ecu::operations::comparams::Execution,
    _lease: ExecutionLease,
}

impl ComparamExecution {
    pub(crate) fn new(
        execution: sovd_ecu::operations::comparams::Execution,
        communication_guard: CommunicationGuard,
    ) -> Self {
        Self {
            execution,
            _lease: ExecutionLease {
                _guard: communication_guard,
            },
        }
    }

    pub(crate) fn snapshot(&self) -> sovd_ecu::operations::comparams::Execution {
        self.execution.clone()
    }
}

impl std::ops::Deref for ComparamExecution {
    type Target = sovd_ecu::operations::comparams::Execution;

    fn deref(&self) -> &Self::Target {
        &self.execution
    }
}

impl std::ops::DerefMut for ComparamExecution {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.execution
    }
}

/// Response parameters of an async execution.
///
/// Byte fields cannot be identified in mapped JSON anymore, so the UDS
/// response is kept and only mapped to JSON when it is read, in the binary
/// encoding of the reading request. This way later requests can use another
/// encoding than the request that started the execution, without mapping the
/// response up front for every encoding.
pub(crate) struct StoredParameters<M> {
    map: Option<Arc<dyn Fn(cda_interfaces::BinaryEncoding) -> M + Send + Sync>>,
}

impl<M> StoredParameters<M> {
    /// Store `map`, which produces the parameters in the requested encoding.
    pub(crate) fn from_fn(
        map: impl Fn(cda_interfaces::BinaryEncoding) -> M + Send + Sync + 'static,
    ) -> Self {
        Self {
            map: Some(Arc::new(map)),
        }
    }
}

impl<M: Default> StoredParameters<M> {
    /// Parameters in the given encoding, empty if nothing is stored.
    pub(crate) fn in_encoding(&self, encoding: cda_interfaces::BinaryEncoding) -> M {
        self.map
            .as_ref()
            .map_or_else(M::default, |map| map(encoding))
    }
}

impl<M> Default for StoredParameters<M> {
    fn default() -> Self {
        Self { map: None }
    }
}

impl<M> Clone for StoredParameters<M> {
    fn clone(&self) -> Self {
        Self {
            map: self.map.as_ref().map(Arc::clone),
        }
    }
}

impl<M> std::fmt::Debug for StoredParameters<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredParameters")
            .field("stored", &self.map.is_some())
            .finish()
    }
}

/// Stored state for a single ECU routine execution (async lifecycle).
#[derive(Debug)]
pub(crate) struct ServiceExecution {
    pub parameters: StoredParameters<serde_json::Map<String, serde_json::Value>>,
    pub status: sovd_ecu::operations::ExecutionStatus,
    pub in_flight: bool,
    pub is_created: bool,
    communication_lease: Option<ExecutionLease>,
}

impl Clone for ServiceExecution {
    fn clone(&self) -> Self {
        Self {
            parameters: self.parameters.clone(),
            status: self.status.clone(),
            in_flight: self.in_flight,
            is_created: self.is_created,
            communication_lease: None,
        }
    }
}

impl ServiceExecution {
    pub(crate) fn complete(&mut self) {
        self.status = sovd_ecu::operations::ExecutionStatus::Completed;
        self.communication_lease = None;
    }
}

impl ExecutionStatus for ServiceExecution {
    fn execution_status(&self) -> &sovd_ecu::operations::ExecutionStatus {
        &self.status
    }
    fn is_in_flight(&self) -> bool {
        self.in_flight
    }
    fn set_in_flight(&mut self, in_flight: bool) {
        self.in_flight = in_flight;
    }
    fn is_created(&self) -> bool {
        self.is_created
    }
    fn set_created(&mut self, created: bool) {
        self.is_created = created;
    }
    fn placeholder(communication_guard: CommunicationGuard) -> Self {
        ServiceExecution {
            parameters: StoredParameters::default(),
            status: sovd_ecu::operations::ExecutionStatus::Running,
            in_flight: false,
            is_created: false,
            communication_lease: Some(ExecutionLease {
                _guard: communication_guard,
            }),
        }
    }
}

/// Stored state for a functional-group routine execution (async lifecycle).
/// Unlike `ServiceExecution`, parameters are keyed by ECU name so that
/// per-ECU identity is preserved across the execution lifecycle.
#[derive(Debug)]
pub(crate) struct FgServiceExecution {
    pub parameters: StoredParameters<HashMap<String, serde_json::Map<String, serde_json::Value>>>,
    pub status: sovd_ecu::operations::ExecutionStatus,
    pub in_flight: bool,
    pub is_created: bool,
    communication_lease: Option<ExecutionLease>,
}

impl Clone for FgServiceExecution {
    fn clone(&self) -> Self {
        Self {
            parameters: self.parameters.clone(),
            status: self.status.clone(),
            in_flight: self.in_flight,
            is_created: self.is_created,
            communication_lease: None,
        }
    }
}

impl FgServiceExecution {
    pub(crate) fn complete(&mut self) {
        self.status = sovd_ecu::operations::ExecutionStatus::Completed;
        self.communication_lease = None;
    }
}

impl ExecutionStatus for FgServiceExecution {
    fn execution_status(&self) -> &sovd_ecu::operations::ExecutionStatus {
        &self.status
    }
    fn is_in_flight(&self) -> bool {
        self.in_flight
    }
    fn set_in_flight(&mut self, in_flight: bool) {
        self.in_flight = in_flight;
    }
    fn is_created(&self) -> bool {
        self.is_created
    }
    fn set_created(&mut self, created: bool) {
        self.is_created = created;
    }
    fn placeholder(communication_guard: CommunicationGuard) -> Self {
        FgServiceExecution {
            parameters: StoredParameters::default(),
            status: sovd_ecu::operations::ExecutionStatus::Running,
            in_flight: false,
            is_created: false,
            communication_lease: Some(ExecutionLease {
                _guard: communication_guard,
            }),
        }
    }
}

/// Implementation of [`LockStateProvider`] that reads from the in-memory [`Locks`] state.
pub struct SovdLockStateProvider {
    locks: Arc<RwLock<Arc<Locks>>>,
}

impl SovdLockStateProvider {
    /// Creates a new provider wrapping the given shared [`Locks`] state.
    #[must_use]
    pub fn new(locks: Arc<Locks>) -> Self {
        Self {
            locks: Arc::new(RwLock::new(locks)),
        }
    }

    /// Verifies lock state permits a runtime configuration update.
    ///
    /// # Errors
    /// Returns an error if any ECU or functional-group lock is currently held.
    pub async fn prepare_runtime_update(&self) -> Result<(), locks::LockUpdateError> {
        self.locks
            .read()
            .await
            .as_ref()
            .prepare_runtime_update()
            .await
    }

    pub async fn current_locks(&self) -> Arc<Locks> {
        self.locks.read().await.clone()
    }
}

#[async_trait]
impl LockStateProvider for SovdLockStateProvider {
    async fn vehicle_lock_owner_sub(&self) -> Option<String> {
        let locks = self.locks.read().await.clone();
        locks.vehicle_lock_owner_sub().await
    }

    async fn has_non_vehicle_locks(&self) -> bool {
        let locks = self.locks.read().await.clone();
        locks.has_non_vehicle_locks().await
    }
}

#[async_trait]
impl cda_interfaces::request_authorization::RequestLockProvider for SovdLockStateProvider {
    async fn current_lock(
        &self,
        target: &cda_interfaces::request_authorization::UdsRequestTarget,
    ) -> Option<cda_interfaces::request_authorization::RequestLockContext> {
        // Resolve the current `Locks` per call so runtime reloads are observed, and release
        // the provider guard before inspecting lock state.
        let locks = self.locks.read().await.clone();
        locks.request_lock_for(target).await
    }
}

/// Resets an execution's request-level concurrency marker when processing ends or is cancelled.
pub(crate) struct ExecutionRequestGuard<'a, T: ExecutionStatus> {
    executions: &'a ExecutionLock<T>,
    service: String,
    exec_id: Uuid,
    snapshot: T,
}

impl<T: ExecutionStatus> ExecutionRequestGuard<'_, T> {
    pub(crate) fn snapshot(&self) -> &T {
        &self.snapshot
    }
}

impl<T: ExecutionStatus> Drop for ExecutionRequestGuard<'_, T> {
    fn drop(&mut self) {
        if let Some(exec) = lock_write(self.executions)
            .get_mut(&self.service)
            .and_then(|entries| entries.get_mut(&self.exec_id))
        {
            exec.set_in_flight(false);
        }
    }
}

/// Acquires a write lock on `executions`, looks up `exec_id` under the given
/// `service` key, marks it `in_flight = true`, and returns a guard containing a
/// snapshot of the execution. Returns `Err(ErrorWrapper)` on not-found or conflict.
pub(crate) fn guard_execution<'a, T: ExecutionStatus + Clone>(
    executions: &'a ExecutionLock<T>,
    service: &str,
    exec_id: Uuid,
    include_schema: bool,
    conflict_msg: &str,
) -> Result<ExecutionRequestGuard<'a, T>, error::ErrorWrapper> {
    let snapshot = {
        let mut guard = lock_write(executions);
        let op_map = guard
            .get_mut(service)
            .and_then(|m| m.get_mut(&exec_id))
            // Treat placeholders (is_created == false) as non-existent.
            .filter(|e| e.is_created());
        match op_map {
            None => {
                return Err(error::ErrorWrapper {
                    error: error::ApiError::NotFound(Some(format!(
                        "Execution with id {exec_id} not found"
                    ))),
                    include_schema,
                });
            }
            Some(exec) if exec.is_in_flight() => {
                return Err(error::ErrorWrapper {
                    error: error::ApiError::Conflict(conflict_msg.to_owned()),
                    include_schema,
                });
            }
            Some(exec) => {
                exec.set_in_flight(true);
                exec.clone()
            }
        }
    };
    Ok(ExecutionRequestGuard {
        executions,
        service: service.to_owned(),
        exec_id,
        snapshot,
    })
}

/// Checks for a running-execution conflict and, if none exists,
/// inserts a placeholder entry so that a second concurrent POST for the same
/// operation will see a `409 Conflict`.
///
/// On success the returned [`Uuid`] identifies the reserved execution slot.
/// The inserted placeholder owns the communication guard and releases it when
/// the execution is completed or removed.
///
/// Runtime-update admission is enforced by the request guard and communication
/// access, so this function only reserves a per-service execution slot.
pub(crate) fn reserve_execution<E: ExecutionStatus>(
    executions: &ExecutionLock<E>,
    service: &str,
    display_name: &str,
    include_schema: bool,
    id: Uuid,
    communication_guard: CommunicationGuard,
) -> Result<Uuid, error::ErrorWrapper> {
    let mut guard = lock_write(executions);
    let has_running = guard.get(service).is_some_and(|m| {
        m.values()
            .any(|e| *e.execution_status() == sovd_ecu::operations::ExecutionStatus::Running)
    });
    if has_running {
        return Err(error::ErrorWrapper {
            error: error::ApiError::Conflict(format!(
                "An execution for operation '{display_name}' is already in progress"
            )),
            include_schema,
        });
    }
    let mut entry = E::placeholder(communication_guard);
    entry.set_in_flight(true);
    guard
        .entry(service.to_owned())
        .or_default()
        .insert(id, entry);
    Ok(id)
}

/// Publishes a communication lease before making its execution visible, so every
/// visible execution has an owner that can release the lease.
pub(crate) fn acquire_and_reserve_execution<E: ExecutionStatus>(
    communication_access: &dyn CommunicationAccess,
    executions: Arc<ExecutionLock<E>>,
    service: &str,
    display_name: &str,
    include_schema: bool,
) -> Result<ExecutionReservation<E>, error::ErrorWrapper> {
    let communication_guard =
        acquire_communication_activity(communication_access).map_err(|error| {
            error::ErrorWrapper {
                error,
                include_schema,
            }
        })?;
    let exec_id = Uuid::new_v4();
    reserve_execution(
        &executions,
        service,
        display_name,
        include_schema,
        exec_id,
        communication_guard,
    )?;
    Ok(ExecutionReservation::new(
        executions,
        service.to_owned(),
        exec_id,
    ))
}

/// Updates a previously reserved execution with the received parameters,
/// sets `is_created(true)`, and clears the `in_flight` flag.
/// After this step GET/DELETE requests can be called for this execution.
pub(crate) fn finalize_execution<E: ExecutionStatus>(
    executions: &ExecutionLock<E>,
    service: &str,
    exec_id: &Uuid,
    update_fn: impl FnOnce(&mut E),
) {
    let mut guard = lock_write(executions);
    if let Some(exec) = guard.get_mut(service).and_then(|m| m.get_mut(exec_id)) {
        update_fn(exec);
        exec.set_created(true);
        exec.set_in_flight(false);
    }
}

/// Removes a previously reserved execution slot. Called on error or after
/// a synchronous operation completes (sync operations do not persist
/// execution state).
pub(crate) fn remove_reserved_execution<E>(
    executions: &ExecutionLock<E>,
    service: &str,
    exec_id: &Uuid,
) {
    let mut guard = lock_write(executions);
    if let Some(map) = guard.get_mut(service) {
        map.shift_remove(exec_id);
        if map.is_empty() {
            guard.remove(service);
        }
    }
}

#[derive(Clone)]
pub(crate) struct WebserverState<T: UdsEcu + Clone> {
    api_config: crate::api_config::SovdApiConfig,
    uds: T,
    locks: Arc<Locks>,
    flash_data: Arc<RwLock<sovd_interfaces::sovd2uds::FileList>>,
    flash_functional_class_default: Arc<str>,
    components_config: Arc<RwLock<ComponentsConfig>>,
    communication_access: Arc<dyn CommunicationAccess>,
    #[cfg_attr(
        not(feature = "doip-direct-connect"),
        allow(dead_code, reason = "only used by the direct connect operation")
    )]
    doip_connect: Option<Arc<dyn DoipConnect>>,
}

/// Lists `resources` as links below the internal `collection_path`.
pub(crate) fn resource_response(
    base: &ExternalBase,
    collection_path: &str,
    resources: Vec<(&str, Option<&str>)>,
    include_schema: bool,
) -> Response {
    let items = resources
        .into_iter()
        .map(|(name, path)| {
            let id = path.unwrap_or(name);
            sovd_interfaces::Resource {
                name: name.to_string(),
                href: base.url(&format!("{collection_path}/{id}")),
                id: id.to_string(),
                translation_id: None,
            }
        })
        .collect();

    let schema = if include_schema {
        Some(crate::sovd::create_schema!(sovd_interfaces::Resource))
    } else {
        None
    };

    let components = sovd_interfaces::ResourceResponse { items, schema };
    (StatusCode::OK, Json(components)).into_response()
}

/// Builds a data list from `(id, category)` pairs, using the id as name.
pub(crate) fn data_list_response(data: Vec<(String, String)>, include_schema: bool) -> Response {
    let items = data
        .into_iter()
        .map(
            |(id, category)| sovd_interfaces::components::ecu::ComponentDataInfo {
                category,
                name: id.clone(),
                id,
            },
        )
        .collect();
    let schema = if include_schema {
        Some(create_schema!(
            sovd_interfaces::components::ecu::ComponentData
        ))
    } else {
        None
    };
    (
        StatusCode::OK,
        Json(sovd_interfaces::components::ecu::ComponentData { items, schema }),
    )
        .into_response()
}

/// Returns the ECU name and mode id if `path` is the path of a single ECU mode,
/// i.e. `/sovd/v1/components/{ecu}/modes/{mode}` with the default base path.
fn ecu_mode_path<'a>(path: &'a str, components_path: &str) -> Option<(&'a str, &'a str)> {
    let rest = path.strip_prefix(components_path)?.strip_prefix('/')?;
    let (ecu, mode) = rest.split_once("/modes/")?;
    (!ecu.is_empty() && !ecu.contains('/') && !mode.is_empty() && !mode.contains('/'))
        .then_some((ecu, mode))
}

/// `OpenAPI` filter for the vehicle routes that hides the paths of ECU modes the ECU
/// does not support.
///
/// The ECU routes are registered before variant detection, so all ECUs get all mode
/// routes. Modes that depend on optional UDS services are removed from the documentation
/// of ECUs whose detected variant lacks these services, consistent with the `/modes`
/// listing (see [`components::ecu::modes::is_mode_available`]).
///
/// The lookup is passive: building the documentation must not activate the vehicle
/// communication or start variant detection. ECUs whose variant has not been detected
/// yet are documented without their optional modes.
pub(crate) fn vehicle_openapi_paths_filter<T: UdsEcu + Clone + Send + Sync + 'static>(
    uds: T,
    api_config: crate::api_config::SovdApiConfig,
) -> crate::OpenApiPathsFilter {
    Arc::new(move |paths: Vec<String>| {
        let uds = uds.clone();
        let components_path = api_config.path("/components");
        Box::pin(async move {
            let mut hidden = HashSet::new();
            for path in paths {
                let Some((ecu, mode)) = ecu_mode_path(&path, &components_path) else {
                    continue;
                };
                if !components::ecu::modes::is_mode_available(
                    &uds,
                    ecu,
                    mode,
                    cda_interfaces::VariantLookupMode::Passive,
                )
                .await
                {
                    hidden.insert(path);
                }
            }
            hidden
        })
    })
}

pub async fn route<
    T: UdsEcu + SchemaProvider + EmbeddedFilesProvider + Clone,
    S: SecurityPluginLoader,
>(
    config: crate::VehicleConfig,
    uds: &T,
    locks: Arc<Locks>,
    communication_access: Arc<dyn CommunicationAccess>,
    doip_connect: Option<Arc<dyn DoipConnect>>,
) -> ApiRoutes {
    let flash_data = Arc::new(RwLock::new(sovd_interfaces::sovd2uds::FileList {
        files: Vec::new(),
        path: Some(PathBuf::from(config.flash_files_path)),
        schema: None,
    }));
    let state = WebserverState {
        api_config: config.api_config,
        uds: uds.clone(),
        locks,
        flash_data: Arc::clone(&flash_data),
        flash_functional_class_default: Arc::from(config.flash_functional_class_default),
        components_config: Arc::new(RwLock::new(config.components_config)),
        communication_access,
        doip_connect,
    };

    let mut ecu_docs = FinishedDocs::default();
    let router = components_route::<T>(state.clone(), &mut ecu_docs).await;

    let router = vehicle_route::<T, S>(state, router, config.functional_group_config)
        .await
        .layer(middleware::from_fn(security_plugin_middleware::<S>))
        .with_state(uds.clone());
    ApiRoutes::finish_routes(router, ecu_docs)
}

async fn vehicle_route<T: UdsEcu + SchemaProvider + Clone, S: SecurityPluginLoader>(
    state: WebserverState<T>,
    router: Routes<WebserverState<T>>,
    functional_group_config: FunctionalDescriptionConfig,
) -> Routes<T> {
    let network_structure_path = state
        .api_config
        .path(cda_interfaces::topology::NETWORK_STRUCTURE_PATH);
    let functions = functions::functional_groups::create_functional_group_routes(
        state.clone(),
        functional_group_config,
    )
    .await;
    let routes = router.nest(&state.api_config.path("/functions"), functions);
    let max_lock_secs = state.locks.max_lock_expiration_secs();
    // Preliminary: ECU connection management is expected to move into the topology
    // plugin. Only offered if built with the feature, and enabled in the configuration.
    #[cfg(feature = "doip-direct-connect")]
    let routes = apps::sovd2uds::operations::doip_connect_ecu::add_routes(routes, &state);
    let routes = routes.bulk_data(
        &state.api_config.path("/apps/sovd2uds/bulk-data/flashfiles"),
        routing::get_with(
            apps::sovd2uds::bulk_data::flash_files::get,
            apps::sovd2uds::bulk_data::flash_files::docs_get,
        ),
    );
    routes
        .entity(
            &state.api_config.path("/apps/sovd2uds"),
            routing::get(apps::sovd2uds::get::<T>),
        )
        .api_route(
            &state.api_config.path("/locks"),
            routing::post_with(locks::vehicle::post, |op| {
                openapi::lock_expiration_maximum(locks::vehicle::docs_post(op), max_lock_secs)
            })
            .get_with(locks::vehicle::get, locks::vehicle::docs_get),
        )
        .api_route(
            &state.api_config.path("/locks/{lock}"),
            routing::get_with(locks::vehicle::lock::get, locks::vehicle::lock::docs_get)
                .put_with(locks::vehicle::lock::put, |op| {
                    openapi::lock_expiration_maximum(
                        locks::vehicle::lock::docs_put(op),
                        max_lock_secs,
                    )
                })
                .delete_with(
                    locks::vehicle::lock::delete,
                    locks::vehicle::lock::docs_delete,
                ),
        )
        .route(&state.api_config.base_path, routing::get(vehicle::get::<T>))
        .route(
            &state.api_config.path("/data"),
            routing::get(vehicle::data_get),
        )
        .route(
            &state.api_config.path("/apps"),
            routing::get(apps::get::<T>),
        )
        .route(
            &state.api_config.path("/apps/sovd2uds/data"),
            routing::get(apps::sovd2uds::data_get),
        )
        .route(
            &state.api_config.path("/apps/sovd2uds/bulk-data"),
            routing::get(apps::sovd2uds::bulk_data::get::<T>),
        )
        .route(
            &state.api_config.path("/apps/sovd2uds/operations"),
            routing::get(apps::sovd2uds::operations_get),
        )
        .route(
            &state.api_config.path("/authorize"),
            routing::post(S::authorize),
        )
        .with_state(state)
        .data(
            &network_structure_path,
            apps::sovd2uds::data::NETWORKSTRUCTURE_CATEGORY,
            routing::get_with(
                apps::sovd2uds::data::networkstructure::get::<T>,
                apps::sovd2uds::data::networkstructure::docs_get,
            ),
        )
}

async fn get_components<T: UdsEcu + SchemaProvider + Clone>(
    State(state): State<WebserverState<T>>,
    Extension(catalog): Extension<Arc<ResourceCatalog>>,
    UseApi(base, _): UseApi<ExternalBase, String>,
    WithRejection(Query(query), _): WithRejection<Query<IncludeSchemaQuery>, ApiError>,
) -> Response {
    let ecu_to_resource = |ecu: String| {
        let id = ecu.to_lowercase();
        Resource {
            href: base.url(&state.api_config.path(&format!("/components/{id}"))),
            id,
            name: ecu,
            translation_id: None,
        }
    };
    let ecus = catalog.entities(&state.api_config.path("/components"));
    let components_config = state.components_config.read().await;
    let mut additional_fields: HashMap<String, Vec<Resource>> = HashMap::new();
    for (key, conditions) in &components_config.additional_fields {
        let items = state
            .uds
            .get_ecus_with_sds(true, conditions)
            .await
            .into_iter()
            .filter(|ecu| ecus.iter().any(|(id, _)| id.eq_ignore_ascii_case(ecu)))
            .map(ecu_to_resource)
            .collect::<Vec<_>>();
        additional_fields.insert(key.to_owned(), items);
    }

    let mut schema = if query.include_schema {
        Some(create_schema!(ComponentsResponse<Resource>))
    } else {
        None
    };
    if !additional_fields.is_empty()
        && let Some(ref mut schema) = schema
    {
        let subschema = create_schema!(Resource);
        for entry in additional_fields.keys() {
            if let Some(properties) = schema.get_mut("properties").and_then(|v| v.as_object_mut()) {
                properties.insert(entry.to_owned(), subschema.clone().to_value());
            }
        }
    }
    (
        StatusCode::OK,
        Json(ComponentsResponse::<Resource> {
            items: ecus
                .into_iter()
                .map(|(id, name)| Resource {
                    href: base.url(&state.api_config.path(&format!("/components/{id}"))),
                    id,
                    name,
                    translation_id: None,
                })
                .collect::<Vec<_>>(),
            additional_fields,
            schema,
        }),
    )
        .into_response()
}

fn docs_components(op: TransformOperation) -> TransformOperation {
    op.description("Get a list of the available components with their paths")
        .response_with::<200, Json<sovd_interfaces::ResourceResponse>, _>(|res| {
            res.example(sovd_interfaces::ResourceResponse {
                items: vec![sovd_interfaces::Resource {
                    href: "/sovd/v1/components/my_ecu".into(),
                    id: "my_ecu".into(),
                    name: "My ECU".into(),
                    translation_id: None,
                }],
                schema: None,
            })
        })
}

/// The ECU routers are nested through `ecu_docs`, which finishes their documentation one
/// ECU at a time: with dozens of ECUs, the in-memory documentation of all of them at once
/// is a large startup peak that the allocator cannot fully return afterwards.
async fn components_route<T: UdsEcu + SchemaProvider + EmbeddedFilesProvider + Clone>(
    state: WebserverState<T>,
    ecu_docs: &mut FinishedDocs,
) -> Routes<WebserverState<T>> {
    let mut router = Routes::new(Router::new().api_route(
        &state.api_config.path("/components"),
        get_with(get_components, docs_components),
    ));
    let mut ecus = state.uds.get_physical_ecus().await;
    for ecu_name in ecus.drain(0..) {
        let (ecu_path, nested) = ecu_route::<T>(&ecu_name, &state);
        router = router.nest_entity_finished(ecu_docs, &ecu_path, &ecu_name, nested);
    }
    router.with_state(state)
}

#[allow(
    clippy::too_many_lines,
    reason = "Route creation kept together for structural clarity"
)]
fn ecu_route<T: UdsEcu + SchemaProvider + EmbeddedFilesProvider + Clone>(
    ecu_name: &str,
    state: &WebserverState<T>,
) -> (String, Routes) {
    let ecu_lower = ecu_name.to_lowercase();
    let ecu_path = state.api_config.path(&format!("/components/{ecu_lower}"));
    let ecu_state = WebserverEcuState {
        ecu_name: Arc::from(ecu_lower.as_str()),
        ecu_path: Arc::from(ecu_path.as_str()),
        uds: state.uds.clone(),
        locks: Arc::<Locks>::clone(&state.locks),
        comparam_executions: Arc::new(RwLock::new(IndexMap::new())),
        communication_access: Arc::clone(&state.communication_access),
        service_executions: Arc::new(StdRwLock::new(HashMap::default())),
        flash_data: Arc::clone(&state.flash_data),
        flash_functional_class_default: Arc::clone(&state.flash_functional_class_default),
    };
    let max_lock_secs = state.locks.max_lock_expiration_secs();

    let router = Router::new()
        .api_route(
            "/",
            routing::get_with(components::ecu::get, components::ecu::docs_get)
                .post_with(components::ecu::post, components::ecu::docs_put)
                .put_with(components::ecu::put, components::ecu::docs_put),
        )
        .api_route(
            "/locks",
            routing::post_with(locks::ecu::post, |op| {
                openapi::lock_expiration_maximum(locks::ecu::docs_post(op), max_lock_secs)
            })
            .get_with(locks::ecu::get, locks::ecu::docs_get),
        )
        .api_route(
            "/locks/{lock}",
            routing::delete_with(locks::ecu::lock::delete, locks::ecu::lock::docs_delete)
                .put_with(locks::ecu::lock::put, |op| {
                    openapi::lock_expiration_maximum(locks::ecu::lock::docs_put(op), max_lock_secs)
                })
                .get_with(locks::ecu::lock::get, locks::ecu::lock::docs_get),
        )
        .api_route(
            "/configurations",
            routing::get_with(configurations::get, configurations::docs_get),
        )
        .api_route(
            "/configurations/{service}",
            routing::put_with(
                configurations::diag_service::put,
                configurations::diag_service::docs_put,
            )
            .get_with(data::diag_service::get, data::diag_service::docs_get),
        )
        .api_route(
            "/configurations/{service}/docs",
            routing::get_with(
                configurations::diag_service::docs_endpoint::get,
                configurations::diag_service::docs_endpoint::docs_transform,
            ),
        )
        .api_route("/data", routing::get_with(data::get, data::docs_get))
        .api_route(
            "/data-categories",
            routing::get_with(data_categories::get, data_categories::docs_get),
        )
        .api_route(
            "/data/{service}",
            routing::get_with(data::diag_service::get, data::diag_service::docs_get)
                .put_with(data::diag_service::put, data::diag_service::docs_put),
        )
        .api_route(
            "/data/{service}/docs",
            routing::get_with(
                data::diag_service::docs_endpoint::get,
                data::diag_service::docs_endpoint::docs_transform,
            ),
        )
        .api_route(
            "/genericservice",
            routing::put_with(genericservice::put, genericservice::docs_put),
        )
        .api_route(
            "/operations",
            routing::get_with(operations::get, operations::docs_get),
        )
        .api_route(
            "/operations/{service}",
            routing::get_with(operations::service::get, operations::service::docs_get),
        )
        .api_route(
            "/operations/{service}/docs",
            routing::get_with(
                operations::service::docs_endpoint::get,
                operations::service::docs_endpoint::docs_transform,
            ),
        )
        .api_route(
            "/operations/comparam/executions",
            routing::get_with(
                operations::comparams::executions::get,
                operations::comparams::executions::docs_get,
            )
            .post_with(
                operations::comparams::executions::post,
                operations::comparams::executions::docs_post,
            ),
        )
        .api_route(
            "/operations/comparam/executions/{id}",
            routing::get_with(
                operations::comparams::executions::id::get,
                operations::comparams::executions::id::docs_get,
            )
            .delete_with(
                operations::comparams::executions::id::delete,
                operations::comparams::executions::id::docs_delete,
            )
            .put_with(
                operations::comparams::executions::id::put,
                operations::comparams::executions::id::docs_put,
            ),
        )
        .api_route(
            "/operations/{service}/executions",
            routing::get_with(
                operations::service::executions::get,
                operations::service::executions::docs_get,
            )
            .post_with(
                operations::service::executions::post,
                operations::service::executions::docs_post,
            ),
        )
        .api_route(
            "/operations/{service}/executions/{id}",
            routing::get_with(
                operations::service::executions::id::get,
                operations::service::executions::id::docs_get,
            )
            .delete_with(
                operations::service::executions::id::delete,
                operations::service::executions::id::docs_delete,
            ),
        )
        .api_route("/status", routing::get_with(status::get, status::docs_get))
        .api_route(
            "/status/restart",
            routing::put_with(
                status::restart_entity::put,
                status::restart_entity::docs_put,
            ),
        )
        .api_route("/modes", routing::get_with(modes::get, modes::docs_get))
        .api_route(
            "/x-single-ecu-jobs",
            routing::get_with(
                x_single_ecu_jobs::single_ecu::get,
                x_single_ecu_jobs::single_ecu::docs_get,
            ),
        )
        .api_route(
            "/x-single-ecu-jobs/{job_name}",
            routing::get_with(
                x_single_ecu_jobs::single_ecu::name::get,
                x_single_ecu_jobs::single_ecu::name::docs_get,
            ),
        )
        .route(
            "/x-sovd2uds-download",
            routing::get(x_sovd2uds_download::get),
        )
        .api_route(
            "/x-sovd2uds-download/requestdownload",
            routing::put_with(
                x_sovd2uds_download::request_download::put,
                x_sovd2uds_download::request_download::docs_put,
            ),
        )
        .api_route(
            "/x-sovd2uds-download/flashtransfer",
            routing::post_with(
                x_sovd2uds_download::flash_transfer::post,
                x_sovd2uds_download::flash_transfer::docs_post,
            )
            .get_with(
                x_sovd2uds_download::flash_transfer::get,
                x_sovd2uds_download::flash_transfer::docs_get,
            ),
        )
        .api_route(
            "/x-sovd2uds-download/flashtransfer/{id}",
            routing::get_with(
                x_sovd2uds_download::flash_transfer::id::get,
                x_sovd2uds_download::flash_transfer::id::docs_get,
            )
            .delete_with(
                x_sovd2uds_download::flash_transfer::id::delete,
                x_sovd2uds_download::flash_transfer::id::docs_delete,
            ),
        )
        .api_route(
            "/x-sovd2uds-download/transferexit",
            routing::put_with(
                x_sovd2uds_download::transferexit::put,
                x_sovd2uds_download::transferexit::docs_put,
            ),
        )
        .api_route(
            "/faults",
            routing::get_with(faults::get, faults::docs_get)
                .delete_with(faults::delete, faults::docs_delete)
                .layer(middleware::map_request(faults::normalize_scope_query_key)),
        )
        .api_route(
            "/faults/{id}",
            routing::get_with(faults::id::get, faults::id::docs_get)
                .delete_with(faults::id::delete, faults::id::docs_delete),
        );

    let router = Routes::new(router)
        .mode(
            &format!("/modes/{}", mode_ids::SESSION_ID),
            mode_ids::SESSION_NAME,
            routing::get_with(modes::session::get, modes::session::docs_get)
                .put_with(modes::session::put, modes::session::docs_put),
        )
        .mode(
            &format!("/modes/{}", mode_ids::SECURITY_ID),
            mode_ids::SECURITY_NAME,
            routing::get_with(modes::security::get, modes::security::docs_get)
                .put_with(modes::security::put, modes::security::docs_put),
        )
        .mode(
            &format!("/modes/{}", mode_ids::COMM_CONTROL_ID),
            mode_ids::COMM_CONTROL_NAME,
            routing::get_with(modes::commctrl::get, modes::commctrl::docs_get)
                .put_with(modes::commctrl::put, modes::commctrl::docs_put),
        )
        .mode(
            &format!("/modes/{}", mode_ids::DTC_SETTING_ID),
            mode_ids::DTC_SETTING_NAME,
            routing::get_with(modes::dtcsetting::get, modes::dtcsetting::docs_get)
                .put_with(modes::dtcsetting::put, modes::dtcsetting::docs_put),
        )
        .mode(
            &format!("/modes/{}", mode_ids::AUTHENTICATION_ID),
            mode_ids::AUTHENTICATION_NAME,
            routing::get_with(modes::authentication::get, modes::authentication::docs_get)
                .put_with(modes::authentication::put, modes::authentication::docs_put),
        )
        .with_state(ecu_state.clone())
        .with_path_items(crate::openapi::defunct_lock_path)
        .with_path_items(|op| op.tag(ecu_name));

    (
        ecu_path,
        router.merge(bulk_data_routes(ecu_state, ecu_name)),
    )
}

/// Bulk-data routes (Table 7). They are also served under the former
/// `x-sovd2uds-bulk-data` path, so existing clients keep working.
fn bulk_data_routes<T: UdsEcu + SchemaProvider + EmbeddedFilesProvider + Clone>(
    ecu_state: WebserverEcuState<T>,
    ecu_name: &str,
) -> Routes {
    [
        (x_sovd2uds_bulk_data::BULK_DATA_PATH, false),
        (x_sovd2uds_bulk_data::DEPRECATED_BULK_DATA_PATH, true),
    ]
    .into_iter()
    .fold(
        Routes::new(Router::new()),
        |router, (prefix, deprecated)| {
            router
                .route(
                    prefix,
                    routing::get(x_sovd2uds_bulk_data::get::<T>)
                        .layer(Extension(x_sovd2uds_bulk_data::BulkDataMount(prefix))),
                )
                .bulk_data(
                    &format!("{prefix}/mdd-embedded-files"),
                    routing::get_with(x_sovd2uds_bulk_data::mdd_embedded_files::get, move |op| {
                        mark_deprecated(
                            x_sovd2uds_bulk_data::mdd_embedded_files::docs_get(op),
                            deprecated,
                        )
                    }),
                )
                .api_route(
                    &format!("{prefix}/mdd-embedded-files/{{id}}"),
                    routing::get_with(
                        x_sovd2uds_bulk_data::mdd_embedded_files::id::get,
                        move |op| {
                            mark_deprecated(
                                x_sovd2uds_bulk_data::mdd_embedded_files::id::docs_get(op),
                                deprecated,
                            )
                        },
                    ),
                )
        },
    )
    .with_state(ecu_state)
    .with_path_items(crate::openapi::defunct_lock_path)
    .with_path_items(|op| op.tag(ecu_name))
}

fn mark_deprecated(mut op: TransformOperation<'_>, deprecated: bool) -> TransformOperation<'_> {
    op.inner_mut().deprecated = deprecated;
    op
}

fn get_payload_data<'a, T>(
    content_type: Option<&mime::Mime>,
    headers: &HeaderMap,
    body: &'a Bytes,
    binary_encoding: cda_interfaces::BinaryEncoding,
) -> Result<Option<UdsPayloadData>, ApiError>
where
    T: sovd_interfaces::Payload + serde::de::Deserialize<'a>,
{
    let Some(content_type) = content_type else {
        return Ok(None);
    };
    Ok(match (content_type.type_(), content_type.subtype()) {
        (mime::APPLICATION, mime::JSON) => {
            let sovd_request = serde_json::from_slice::<T>(body)
                .map_err(|e| ApiError::BadRequest(format!("Invalid JSON: {e:?}")))?;
            Some(UdsPayloadData::ParameterMap(
                sovd_request.get_data_map(),
                binary_encoding,
            ))
        }
        (mime::APPLICATION, mime::OCTET_STREAM) => get_octet_stream_payload(headers, body)?,
        _ => {
            return Err(ApiError::BadRequest(format!(
                "Unsupported mime-type: {content_type:?}"
            )));
        }
    })
}

fn get_octet_stream_payload(
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Option<UdsPayloadData>, ApiError> {
    let content_length = headers
        .get(header::CONTENT_LENGTH)
        .ok_or_else(|| ApiError::BadRequest("Missing Content-Length".to_owned()))
        .and_then(|v| {
            v.to_str()
                .map_err(|e| ApiError::BadRequest(format!("Invalid Content-Length: {e:?}")))
                .and_then(|v| {
                    v.parse::<usize>()
                        .map_err(|e| ApiError::BadRequest(format!("Invalid Content-Length: {e}")))
                })
        })?;

    if content_length == 0 {
        return Ok(None);
    }

    let mut data = body.to_vec();

    if data.len() < content_length {
        return Err(ApiError::BadRequest(format!(
            "Invalid Content-Length: {content_length} is bigger than the size of the data {}",
            data.len()
        )));
    }

    data.truncate(content_length);

    Ok(Some(UdsPayloadData::Raw(data)))
}

/// Helper Fn to convert a `serde_json::Value` into a `schemars::Schema`, without cloning
fn value_to_schema(mut value: serde_json::Value) -> Result<Schema, ApiError> {
    let value = value
        .as_object_mut()
        .map(std::mem::take)
        .ok_or(ApiError::InternalServerError(Some(
            "Failed to create schema".to_string(),
        )))?;
    Ok(schemars::Schema::from(value))
}

/// Helper Fn to remove descriptions from a schema, in cases where a
/// schema reduced on the necessary parameters for automated parsing is
/// desired.
///
/// Due to schemars not offering an option to skip generating
/// the description from rusts docstrings as a workaround the generated
/// json Value of the schema is traversed recursively and all descriptions
/// are removed.
fn remove_descriptions_recursive(value: &mut serde_json::Value) {
    if let Some(obj) = value.as_object_mut() {
        obj.remove("description");
        for v in obj.values_mut() {
            if v.is_object() || v.is_array() {
                remove_descriptions_recursive(v);
            }
        }
    } else if let Some(arr) = value.as_array_mut() {
        for v in arr {
            if v.is_object() || v.is_array() {
                remove_descriptions_recursive(v);
            }
        }
    }
}

/// This Macro allows to generate a schema for Responses including
/// the inlined schema for the target field.
///
/// # Arguments
/// - `base_type`: The base type for the response schema.
/// - `target_field`: The field in the base type where the sub schema should be inserted.
/// - `sub_schema`: The sub schema to be inserted.
///
/// # Returns
/// A codeblock that returns the enriched response schema
macro_rules! create_response_schema {
    ($base_type:ty, $target_field:expr, $sub_schema:ident) => {{
        use schemars::JsonSchema as _;

        use crate::sovd::error::VendorErrorCode;

        let mut generator = schemars::SchemaGenerator::new(
            schemars::generate::SchemaSettings::draft07().with(|s| s.inline_subschemas = true),
        );
        let mut schema = <$base_type>::json_schema(&mut generator);

        if let Some(props) = schema.get_mut("properties") {
            if let Some(obj) = props.as_object_mut() {
                let value = match $sub_schema {
                    None => serde_json::Value::Null,
                    Some(s) => s.to_value(),
                };
                obj.insert($target_field.into(), value);
                if let Some(errs) = obj.get_mut("errors") {
                    crate::sovd::remove_descriptions_recursive(&mut *errs);
                }
            }
        }

        schema
    }};
}
pub(crate) use create_response_schema;

/// This Macro allows to generate a schema for a type.
/// Ensures that the schema is generated with inlined subschemas
/// and draft07 settings.
#[macro_export]
macro_rules! create_schema {
    ($type_:ty) => {{
        #[allow(
            unused_imports,
            reason = "Import may already be in scope at the macro call site"
        )]
        use schemars::JsonSchema as _;

        let mut generator = schemars::SchemaGenerator::new(
            schemars::generate::SchemaSettings::draft07().with(|s| s.inline_subschemas = true),
        );
        <$type_>::json_schema(&mut generator)
    }};
}
pub use create_schema;

pub(crate) mod static_data {
    use aide::{
        axum::{ApiRouter, routing},
        transform::TransformOperation,
    };
    use axum::{
        Json,
        extract::{Query, State},
        response::{IntoResponse, Response},
    };
    use axum_extra::extract::WithRejection;
    use http::StatusCode;
    use serde::Serialize;

    use crate::{
        dynamic_router::{DynamicRouter, Routes},
        sovd::error::ApiError,
    };

    /// A response served by a static data endpoint.
    ///
    /// Implemented by response types that carry their own optional `schema` field, like the
    /// other SOVD response types. This keeps the response a plain struct, so no shape
    /// requirement on the data has to be checked at runtime.
    ///
    /// The schema is built once by the caller and stored in the data; it is only sent with
    /// `include-schema=true`.
    pub(crate) trait StaticData:
        Serialize + schemars::JsonSchema + Clone + Send + Sync + 'static
    {
        /// Returns the data with `schema` set to the given value.
        #[must_use]
        fn with_schema(self, schema: Option<schemars::Schema>) -> Self;
    }

    impl StaticData for sovd_interfaces::version_info::VersionInfo {
        fn with_schema(self, schema: Option<schemars::Schema>) -> Self {
            Self { schema, ..self }
        }
    }

    impl StaticData for sovd_interfaces::version_info::DataVersion {
        fn with_schema(self, schema: Option<schemars::Schema>) -> Self {
            Self { schema, ..self }
        }
    }

    /// Adds an endpoint serving static data, e.g. the version endpoints.
    /// With `include-schema=true` the response also contains the schema stored in `data`.
    /// The endpoint is listed in its `/data` collection with the given category.
    ///
    /// # Arguments
    /// * `dynamic_router` - The dynamic router to add the endpoint to.
    /// * `data` - The data to return, with its schema set.
    /// * `path` - The path to serve the data from.
    ///   There is no processing of this, it will be returned as is in the response.
    /// * `category` - The data category the collection lists the endpoint with,
    ///   e.g. `identData` (ISO 17978-3 Table 70).
    pub async fn add_static_data_endpoint<T: StaticData>(
        dynamic_router: &DynamicRouter,
        data: T,
        path: &str,
        category: &str,
    ) {
        // The schema is not part of the documented example.
        let data_docs = data.clone().with_schema(None);
        let routes = Routes::new(ApiRouter::new())
            .data(
                path,
                category,
                routing::get_with(get::<T>, move |transformation| {
                    docs_get(transformation, data_docs.clone())
                }),
            )
            .with_state(data);
        // Finish the documentation before the first `.await`, see `DynamicRouter::add_routes`.
        let routes = crate::dynamic_router::ApiRoutes::from(routes);
        dynamic_router.add_routes(routes).await;
    }

    async fn get<T: StaticData>(
        State(data): State<T>,
        WithRejection(Query(query), _): WithRejection<
            Query<sovd_interfaces::IncludeSchemaQuery>,
            ApiError,
        >,
    ) -> Response {
        let data = if query.include_schema {
            data
        } else {
            data.with_schema(None)
        };
        (StatusCode::OK, Json(data)).into_response()
    }

    fn docs_get<T>(op: TransformOperation, data: T) -> TransformOperation
    where
        T: Serialize + schemars::JsonSchema,
    {
        op.description("Get static information")
            .response_with::<200, Json<T>, _>(|res| {
                res.description("Successful response").example(data)
            })
    }

    #[cfg(test)]
    mod tests {
        use axum::body::Body;
        use serde_json::{Value, json};
        use sovd_interfaces::version_info::{DataVersion, SovdInfo, VendorInfo, VersionInfo};
        use tower::ServiceExt;

        use super::*;

        fn version_info() -> VersionInfo {
            VersionInfo {
                sovd_info: vec![SovdInfo {
                    version: "1.1.0".to_owned(),
                    base_uri: "/sovd/v1".to_owned(),
                    vendor_info: VendorInfo {
                        name: "CDA".to_owned(),
                        version: "0.1.0".to_owned(),
                        commit: "abc123".to_owned(),
                        build_date: "2026-11-19".to_owned(),
                    },
                }],
                schema: None,
            }
        }

        fn version_info_with_schema() -> VersionInfo {
            version_info().with_schema(Some(create_schema!(VersionInfo)))
        }

        async fn get_json(router: &DynamicRouter, uri: &str) -> (StatusCode, Value) {
            let request = http::Request::builder()
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let response = router.get_router().await.oneshot(request).await.unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
        }

        #[tokio::test]
        async fn returns_the_data_without_schema_by_default() {
            let router = DynamicRouter::new();
            add_static_data_endpoint(
                &router,
                version_info_with_schema(),
                "/version-info",
                "identData",
            )
            .await;

            let (status, value) = get_json(&router, "/version-info").await;

            assert_eq!(status, StatusCode::OK);
            assert_eq!(value, serde_json::to_value(version_info()).unwrap());
        }

        #[tokio::test]
        async fn returns_the_schema_of_the_data_type() {
            let router = DynamicRouter::new();
            add_static_data_endpoint(
                &router,
                version_info_with_schema(),
                "/version-info",
                "identData",
            )
            .await;

            let (status, value) = get_json(&router, "/version-info?include-schema=true").await;

            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                value.get("schema"),
                Some(&serde_json::to_value(create_schema!(VersionInfo)).unwrap())
            );
            assert_eq!(
                value.pointer("/schema/properties/sovd_info/items/properties/base_uri/type"),
                Some(&json!("string"))
            );
        }

        /// [[ test~sovd-api-version-registrar, Version Registrar Consistency, test ]]
        #[tokio::test]
        async fn version_registration_uses_consistent_values_at_each_supplied_path() {
            let router = DynamicRouter::new();
            let versions = crate::VersionRegistrar::new("CDA", "0.1.0", "abc123", "2026-11-19");
            versions
                .register_version_info(
                    &router,
                    &crate::api_config::SovdApiConfig {
                        base_path: "/sovd/v1".to_owned(),
                    },
                )
                .await;
            versions.register_data(&router, "/custom/version").await;
            versions.register_data(&router, "/other/version").await;

            let (status, value) = get_json(&router, "/version-info").await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(value, serde_json::to_value(version_info()).unwrap());
            let expected = json!({
                "id": "version",
                "data": {
                    "name": "CDA",
                    "api": { "version": "1.1.0" },
                    "implementation": {
                        "version": "0.1.0",
                        "commit": "abc123",
                        "build_date": "2026-11-19"
                    }
                }
            });
            for path in ["/custom/version", "/other/version"] {
                let (status, value) = get_json(&router, path).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(value, expected);
            }
            for (path, schema) in [
                ("/version-info", create_schema!(VersionInfo)),
                ("/custom/version", create_schema!(DataVersion)),
            ] {
                let (status, value) =
                    get_json(&router, &format!("{path}?include-schema=true")).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(
                    value.get("schema"),
                    Some(&serde_json::to_value(schema).unwrap())
                );
            }
            let (status, _) = get_json(&router, "/sovd/v1/data/version").await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }

        #[tokio::test]
        async fn version_info_lists_the_configured_base_path() {
            let router = DynamicRouter::new();
            let versions = crate::VersionRegistrar::new("CDA", "0.1.0", "abc123", "2026-11-19");
            versions
                .register_version_info(&router, &crate::api_config::SovdApiConfig::default())
                .await;

            let expected_base_uris = ["/sovd/v1"];
            for path in ["/version-info", "/sovd/version-info"] {
                let (status, value) = get_json(&router, path).await;
                assert_eq!(status, StatusCode::OK);
                let base_uris: Vec<&str> = value
                    .get("sovd_info")
                    .and_then(serde_json::Value::as_array)
                    .expect("sovd_info is an array")
                    .iter()
                    .map(|entry| {
                        entry
                            .get("base_uri")
                            .and_then(serde_json::Value::as_str)
                            .expect("base_uri is a string")
                    })
                    .collect();
                assert_eq!(base_uris, expected_base_uris, "path {path}");
            }
        }

        #[tokio::test]
        async fn version_info_uses_the_configured_parent_path() {
            for (base_path, parent_path) in [
                ("/diag", None),
                ("/custom/nested/v2", Some("/custom/nested/version-info")),
            ] {
                let router = DynamicRouter::new();
                let versions = crate::VersionRegistrar::new("CDA", "0.1.0", "abc123", "2026-11-19");
                let config = crate::api_config::SovdApiConfig {
                    base_path: base_path.to_owned(),
                };
                versions.register_version_info(&router, &config).await;
                let (status, value) = get_json(&router, "/version-info").await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(
                    value.pointer("/sovd_info/0/base_uri"),
                    Some(&json!(base_path))
                );
                if let Some(path) = parent_path {
                    let (status, parent_value) = get_json(&router, path).await;
                    assert_eq!(status, StatusCode::OK);
                    assert_eq!(parent_value, value);
                }
            }
        }
    }
}

/// Wrapper Struct around [`FieldParseError`] to allow implementing
/// [From] for [`DataError`<VendorErrorCode>]
struct FieldParseErrorWrapper(FieldParseError);
impl From<FieldParseErrorWrapper> for DataError<VendorErrorCode> {
    fn from(value: FieldParseErrorWrapper) -> Self {
        let value: FieldParseError = value.0;
        Self {
            path: value.path,
            error: sovd_interfaces::error::ApiErrorResponse {
                message: "Failed to parse parameter".to_owned(),
                error_code: sovd_interfaces::error::ErrorCode::InvalidResponseContent,
                vendor_code: None,
                parameters: Some(
                    [
                        ("details", value.error.details),
                        ("value", value.error.value),
                    ]
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), serde_json::Value::String(v)))
                    .collect(),
                ),
                error_source: None,
                schema: None,
            },
        }
    }
}

fn field_parse_errors_to_json(
    errors: impl IntoIterator<Item = FieldParseError>,
    data_field_ref: &str,
) -> Vec<DataError<VendorErrorCode>> {
    errors
        .into_iter()
        .map(|v| {
            let mut data_error = DataError::from(FieldParseErrorWrapper(v));
            data_error.path = format!("/{data_field_ref}{}", data_error.path);
            data_error
        })
        .collect()
}

impl IntoSovd for FieldParseError {
    type SovdType = DataError<VendorErrorCode>;

    fn into_sovd(self) -> Self::SovdType {
        FieldParseErrorWrapper(self).into()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use cda_interfaces::{
        UdsEcu,
        communication_control::{
            ActivationCause, CommunicationAccess, CommunicationError, CommunicationState,
            VariantDetectionMode,
        },
        util::std_ext::lock_read,
    };
    use cda_plugin_communication_management::lifecycle::enabled_communication_access_for_test;
    use sovd_interfaces::sovd2uds::FileList;

    use super::*;

    #[tokio::test]
    async fn components_collection_lists_only_installed_entities() {
        use cda_interfaces::mock::MockUdsEcu;
        use tower::ServiceExt;

        fn uds() -> MockUdsEcu {
            let mut mock = MockUdsEcu::new();
            mock.expect_clone().returning(uds);
            mock
        }
        let state = WebserverState {
            api_config: crate::api_config::SovdApiConfig {
                base_path: "/vehicle/v15".to_owned(),
            },
            uds: uds(),
            locks: Arc::new(Locks::new()),
            flash_data: Arc::new(RwLock::new(FileList {
                files: Vec::new(),
                path: None,
                schema: None,
            })),
            flash_functional_class_default: Arc::from("default"),
            components_config: Arc::new(RwLock::new(ComponentsConfig {
                additional_fields: HashMap::default(),
            })),
            communication_access: enabled_communication_access_for_test(),
            doip_connect: None,
        };
        let dr = crate::dynamic_router::DynamicRouter::new();
        dr.add_routes(
            Router::new()
                .route(
                    "/vehicle/v15/components",
                    routing::get(get_components::<MockUdsEcu>),
                )
                .with_state(state),
        )
        .await;
        let nested = Routes::new(Router::new().route("/", routing::get(|| async {})));
        let handle = dr
            .add_routes(Routes::default().nest_entity("/vehicle/v15/components/ecu", "ECU", nested))
            .await;
        let request = || {
            http::Request::builder()
                .uri("/vehicle/v15/components")
                .header(http::header::HOST, "localhost")
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let response = dr.get_router().await.oneshot(request()).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json.get("items")
                .and_then(|items| items.get(0))
                .and_then(|item| item.get("name"))
                .and_then(serde_json::Value::as_str),
            Some("ECU")
        );
        dr.remove_routes(&handle).await;
        let response = dr.get_router().await.oneshot(request()).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json.get("items"), Some(&serde_json::json!([])));
    }

    #[test]
    fn stored_parameters_are_mapped_on_read_in_requested_encoding() {
        let calls = Arc::new(AtomicUsize::new(0));
        let stored = StoredParameters::from_fn({
            let calls = Arc::clone(&calls);
            move |encoding| {
                calls.fetch_add(1, Ordering::SeqCst);
                encoding.encode(&[0x01, 0x02])
            }
        });
        // Nothing is mapped when storing.
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let clone = stored.clone();
        assert_eq!(
            stored.in_encoding(cda_interfaces::BinaryEncoding::Base64),
            "AQI="
        );
        assert_eq!(
            clone.in_encoding(cda_interfaces::BinaryEncoding::Hex),
            "0x01 0x02"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        assert_eq!(
            StoredParameters::<String>::default().in_encoding(cda_interfaces::BinaryEncoding::Hex),
            ""
        );
    }

    #[tokio::test]
    async fn resource_response_includes_resource_ids() {
        let response = resource_response(
            &ExternalBase::new("http", "localhost"),
            "/sovd/v1/apps",
            vec![("SOVD to UDS", Some("sovd2uds")), ("Default", None)],
            false,
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("resource response body");
        let response: serde_json::Value =
            serde_json::from_slice(&body).expect("valid resource response");
        let Some(items) = response.get("items").and_then(serde_json::Value::as_array) else {
            panic!("expected resource response items");
        };
        let [sovd2uds, default] = items.as_slice() else {
            panic!("expected two resource items");
        };
        assert_eq!(
            sovd2uds.get("id").and_then(serde_json::Value::as_str),
            Some("sovd2uds")
        );
        assert_eq!(
            default.get("id").and_then(serde_json::Value::as_str),
            Some("Default")
        );
    }

    #[tokio::test]
    async fn resource_response_href_excludes_query() {
        let response = resource_response(
            &ExternalBase::new("http", "example.com"),
            "/sovd/v1/apps",
            vec![("SOVD to UDS", Some("sovd2uds"))],
            true,
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("resource response body");
        let response: serde_json::Value =
            serde_json::from_slice(&body).expect("valid resource response");
        let href = response
            .pointer("/items/0/href")
            .and_then(serde_json::Value::as_str)
            .expect("href");
        assert_eq!(href, "http://example.com/sovd/v1/apps/sovd2uds");
    }

    struct DeferredCommunicationAccess {
        activation_requests: AtomicUsize,
    }

    struct CountingCommunicationAccess {
        /// Used as counter for active instances.
        /// As tests hold this too active 'access' instances are `Arc::strong_count` - 1
        active: Arc<()>,
    }

    impl CommunicationAccess for CountingCommunicationAccess {
        fn state(&self) -> CommunicationState {
            CommunicationState::Enabled
        }

        fn acquire(&self) -> Result<CommunicationGuard, CommunicationError> {
            Ok(CommunicationGuard::new(Arc::clone(&self.active)))
        }

        fn request_activate(&self, _cause: ActivationCause) -> CommunicationState {
            CommunicationState::Enabled
        }

        fn retry_after(&self) -> Duration {
            Duration::ZERO
        }

        fn variant_detection(&self) -> VariantDetectionMode {
            VariantDetectionMode::Always
        }
    }

    impl CommunicationAccess for DeferredCommunicationAccess {
        fn state(&self) -> CommunicationState {
            CommunicationState::Disabled
        }

        fn acquire(&self) -> Result<CommunicationGuard, CommunicationError> {
            Err(CommunicationError::Disabled)
        }

        fn request_activate(&self, _cause: ActivationCause) -> CommunicationState {
            self.activation_requests.fetch_add(1, Ordering::SeqCst);
            CommunicationState::Disabled
        }

        fn retry_after(&self) -> Duration {
            Duration::from_secs(7)
        }

        fn variant_detection(&self) -> VariantDetectionMode {
            VariantDetectionMode::Always
        }
    }

    #[tokio::test]
    async fn data_list_response_lists_id_name_and_category() {
        let response = data_list_response(
            vec![
                ("version".to_owned(), "identData".to_owned()),
                ("networkstructure".to_owned(), "sysInfo".to_owned()),
            ],
            false,
        );
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(
            value,
            serde_json::json!({ "items": [
                { "id": "version", "name": "version", "category": "identData" },
                { "id": "networkstructure", "name": "networkstructure", "category": "sysInfo" },
            ]})
        );
    }

    /// [[ test~deferred-sovd-admission, Deferred request admission triggers activation and returns a retry hint, test ]]
    #[test]
    fn communication_denial_requests_activation_and_returns_retry_hint() {
        let access = DeferredCommunicationAccess {
            activation_requests: AtomicUsize::new(0),
        };

        let Err(error) = acquire_communication_activity(&access) else {
            panic!("disabled communication must reject acquisition");
        };

        assert_eq!(access.activation_requests.load(Ordering::SeqCst), 1);
        let ApiError::ServiceUnavailable {
            retry_after,
            vendor_code,
            ..
        } = error
        else {
            panic!("disabled communication must return service unavailable");
        };
        assert_eq!(retry_after, Some(Duration::from_secs(7)));
        assert_eq!(vendor_code, Some(VendorErrorCode::CommunicationNotReady));
    }

    #[test]
    fn request_guard_drop_resets_in_flight() {
        let exec_id = Uuid::new_v4();
        let mut entries = IndexMap::new();
        entries.insert(
            exec_id,
            ServiceExecution {
                parameters: crate::sovd::StoredParameters::default(),
                status: sovd_ecu::operations::ExecutionStatus::Running,
                in_flight: false,
                is_created: true,
                communication_lease: None,
            },
        );
        let executions = StdRwLock::new(HashMap::from_iter([("routine".to_owned(), entries)]));

        let Ok(request_guard) = guard_execution(
            &executions,
            "routine",
            exec_id,
            false,
            "execution already in flight",
        ) else {
            panic!("execution must be guarded");
        };
        assert!(
            lock_read(&executions)
                .get("routine")
                .and_then(|entries| entries.get(&exec_id))
                .is_some_and(|execution| execution.in_flight)
        );

        drop(request_guard);

        assert!(
            lock_read(&executions)
                .get("routine")
                .and_then(|entries| entries.get(&exec_id))
                .is_some_and(|execution| !execution.in_flight)
        );
    }

    #[test]
    fn reservation_drop_releases_execution_and_lease() {
        let executions = Arc::new(StdRwLock::new(HashMap::default()));
        let access = CountingCommunicationAccess {
            active: Arc::new(()),
        };

        let Ok(reservation) = acquire_and_reserve_execution::<ServiceExecution>(
            &access,
            Arc::clone(&executions),
            "routine",
            "routine",
            false,
        ) else {
            panic!("enabled communication must reserve execution");
        };
        let id = reservation.exec_id;

        assert_eq!(Arc::strong_count(&access.active), 2);
        assert!(
            lock_read(&executions)
                .get("routine")
                .is_some_and(|entries| entries.contains_key(&id))
        );

        drop(reservation);

        assert_eq!(Arc::strong_count(&access.active), 1);
        assert!(lock_read(&executions).get("routine").is_none());
    }

    #[test]
    fn comparam_execution_removal_releases_lease() {
        let access = CountingCommunicationAccess {
            active: Arc::new(()),
        };
        let Ok(communication_guard) = access.acquire() else {
            panic!("enabled communication must provide a guard");
        };
        let id = Uuid::new_v4();
        let mut executions = IndexMap::new();
        executions.insert(
            id,
            ComparamExecution::new(
                sovd_ecu::operations::comparams::Execution {
                    capability: sovd_ecu::operations::comparams::executions::Capability::Execute,
                    status: sovd_ecu::operations::ExecutionStatus::Running,
                    comparam_override: HashMap::default(),
                },
                communication_guard,
            ),
        );

        assert_eq!(Arc::strong_count(&access.active), 2);
        executions.shift_remove(&id);
        assert_eq!(Arc::strong_count(&access.active), 1);
    }

    #[test]
    fn async_handoff_preserves_execution_and_releases_lease_on_completion() {
        let executions = Arc::new(StdRwLock::new(HashMap::default()));
        let access = CountingCommunicationAccess {
            active: Arc::new(()),
        };
        let Ok(reservation) = acquire_and_reserve_execution::<ServiceExecution>(
            &access,
            Arc::clone(&executions),
            "routine",
            "routine",
            false,
        ) else {
            panic!("enabled communication must reserve execution");
        };

        let id = reservation.commit_async(|execution| {
            execution.parameters = StoredParameters::from_fn(|_| {
                serde_json::Map::from_iter([("result".to_owned(), serde_json::json!("ok"))])
            });
        });

        assert_eq!(Arc::strong_count(&access.active), 2);
        let mut executions_guard = lock_write(&executions);
        let execution = executions_guard
            .get_mut("routine")
            .and_then(|entries| entries.get_mut(&id))
            .expect("async execution");
        assert!(execution.is_created && !execution.in_flight);
        execution.complete();
        drop(executions_guard);

        assert_eq!(Arc::strong_count(&access.active), 1);
        assert!(
            lock_read(&executions)
                .get("routine")
                .is_some_and(|entries| entries.contains_key(&id))
        );
    }

    #[test]
    fn failed_reservation_releases_acquired_lease() {
        let mut entries = IndexMap::new();
        entries.insert(
            Uuid::new_v4(),
            ServiceExecution {
                parameters: crate::sovd::StoredParameters::default(),
                status: sovd_ecu::operations::ExecutionStatus::Running,
                in_flight: false,
                is_created: true,
                communication_lease: None,
            },
        );
        let mut execution_map = HashMap::default();
        execution_map.insert("routine".to_owned(), entries);
        let executions = Arc::new(StdRwLock::new(execution_map));
        let access = CountingCommunicationAccess {
            active: Arc::new(()),
        };

        let result = acquire_and_reserve_execution::<ServiceExecution>(
            &access, executions, "routine", "routine", false,
        );
        let Err(error) = result else {
            panic!("second running execution must be rejected");
        };

        assert!(matches!(error.error, ApiError::Conflict(_)));
        assert_eq!(Arc::strong_count(&access.active), 1);
    }

    /// [[ test~ecu-state-assumed-online-reported-as-online, An `AssumedOnline` ECU is reported like an Online one over SOVD, test ]]
    #[test]
    fn assumed_online_is_reported_like_online() {
        let detected = VariantState::Detected {
            name: "Variant".to_owned(),
            is_base_variant: false,
            is_fallback: false,
        };
        for variant_state in [
            detected,
            VariantState::NotDetected,
            VariantState::NotTested,
            VariantState::Duplicate,
        ] {
            let state = |connectivity| {
                cda_interfaces::EcuState {
                    connectivity,
                    variant_state: variant_state.clone(),
                    variant_index: None,
                }
                .into_sovd()
            };
            assert_eq!(
                state(Connectivity::AssumedOnline),
                state(Connectivity::Online),
                "{variant_state:?}"
            );
        }
        let assumed = |variant_state| {
            cda_interfaces::EcuState {
                connectivity: Connectivity::AssumedOnline,
                variant_state,
                variant_index: None,
            }
            .into_sovd()
        };
        assert_eq!(
            assumed(VariantState::Detected {
                name: "Variant".to_owned(),
                is_base_variant: false,
                is_fallback: false,
            }),
            sovd_ecu::State::Online
        );
        assert_eq!(assumed(VariantState::NotTested), sovd_ecu::State::NotTested);
        assert_eq!(
            assumed(VariantState::NotDetected),
            sovd_ecu::State::NoVariantDetected
        );
        assert_eq!(assumed(VariantState::Duplicate), sovd_ecu::State::Duplicate);
    }

    #[test]
    fn ecu_mode_path_matches_only_single_ecu_modes() {
        assert_eq!(
            ecu_mode_path(
                "/sovd/v1/components/ecu1/modes/authentication",
                "/sovd/v1/components"
            ),
            Some(("ecu1", "authentication"))
        );
        assert_eq!(
            ecu_mode_path(
                "/sovd/v1/components/ecu1/modes/commctrl",
                "/sovd/v1/components"
            ),
            Some(("ecu1", "commctrl"))
        );
        assert_eq!(
            ecu_mode_path("/sovd/v1/components/ecu1/modes", "/sovd/v1/components"),
            None
        );
        assert_eq!(
            ecu_mode_path("/sovd/v1/components/ecu1/modes/", "/sovd/v1/components"),
            None
        );
        assert_eq!(
            ecu_mode_path(
                "/sovd/v1/components//modes/authentication",
                "/sovd/v1/components"
            ),
            None
        );
        assert_eq!(
            ecu_mode_path(
                "/sovd/v1/components/a/b/modes/authentication",
                "/sovd/v1/components"
            ),
            None
        );
        assert_eq!(
            ecu_mode_path(
                "/sovd/v1/functions/fg/modes/commctrl",
                "/sovd/v1/components"
            ),
            None
        );
    }

    #[tokio::test]
    async fn openapi_filter_hides_unsupported_ecu_modes() {
        // The filter clones the UDS handle for every `openapi.json` request.
        // ECU "full" has all optional mode services, ECU "minimal" none of them.
        let mut uds = cda_interfaces::mock::MockUdsEcu::new();
        uds.expect_clone().returning(|| {
            let mut clone = cda_interfaces::mock::MockUdsEcu::new();
            // The documentation must never activate the vehicle communication.
            clone
                .expect_has_authentication_services()
                .withf(|_, mode| *mode == cda_interfaces::VariantLookupMode::Passive)
                .returning(|ecu, _| ecu == "full");
            clone
                .expect_has_services_for_sid()
                .withf(|_, _, mode| *mode == cda_interfaces::VariantLookupMode::Passive)
                .returning(|ecu, _, _| ecu == "full");
            clone
        });
        let filter = vehicle_openapi_paths_filter(
            uds,
            crate::api_config::SovdApiConfig {
                base_path: "/sovd/v1".to_owned(),
            },
        );

        let modes = ["authentication", "commctrl", "dtcsetting", "security"];
        let paths: Vec<String> = ["full", "minimal"]
            .into_iter()
            .flat_map(|ecu| modes.map(|mode| format!("/sovd/v1/components/{ecu}/modes/{mode}")))
            .collect();

        let hidden = filter(paths).await;
        assert_eq!(
            hidden,
            HashSet::from([
                "/sovd/v1/components/minimal/modes/authentication".to_owned(),
                "/sovd/v1/components/minimal/modes/commctrl".to_owned(),
                "/sovd/v1/components/minimal/modes/dtcsetting".to_owned(),
            ])
        );
    }

    /// A mock whose clones are mocks again, so that it can be used as router state.
    pub fn cloneable_mock_uds() -> cda_interfaces::mock::MockUdsEcu {
        let mut mock = cda_interfaces::mock::MockUdsEcu::new();
        mock.expect_clone().returning(cloneable_mock_uds);
        mock
    }

    pub fn create_test_state() -> WebserverState<cda_interfaces::mock::MockUdsEcu> {
        WebserverState {
            api_config: crate::api_config::SovdApiConfig::default(),
            uds: cloneable_mock_uds(),
            locks: Arc::new(Locks::new()),
            flash_data: Arc::new(RwLock::new(FileList {
                files: Vec::new(),
                path: None,
                schema: None,
            })),
            flash_functional_class_default: Arc::from("default"),
            components_config: Arc::new(RwLock::new(ComponentsConfig {
                additional_fields: HashMap::default(),
            })),
            communication_access: enabled_communication_access_for_test(),
            doip_connect: None,
        }
    }

    pub fn create_test_webserver_state<T: UdsEcu + Clone>(
        ecu_name: String,
        uds: T,
    ) -> WebserverEcuState<T> {
        WebserverEcuState {
            ecu_path: format!("/sovd/v1/components/{ecu_name}").into(),
            ecu_name: ecu_name.into(),
            uds,
            locks: Arc::new(Locks::new()),
            comparam_executions: Arc::new(RwLock::new(IndexMap::new())),
            communication_access: enabled_communication_access_for_test(),
            service_executions: Arc::new(StdRwLock::new(HashMap::default())),
            flash_data: Arc::new(RwLock::new(FileList {
                files: Vec::new(),
                path: Some(PathBuf::new()),
                schema: None,
            })),
            flash_functional_class_default: Arc::from("flash_download_upload"),
        }
    }
}
