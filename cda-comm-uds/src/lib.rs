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

use std::{ops::Deref, sync::Arc, time::Duration};

use cda_interfaces::{
    BinaryEncoding, Connectivity, DiagComm, DiagServiceError, DynamicPlugin, EcuGateway,
    EcuManager, HashMap, HashMapExtensions, ReloadComponent, Reloadable, SchemaDescription,
    SchemaProvider, UdsEcu, UdsEcuDb, VariantDetectionActivity, VariantDetectionReceiver,
    communication_control::{ActivationCause, CommunicationAccess, CommunicationGuard},
    diagservices::UdsPayloadData,
    mdd_chunks::{EmbeddedFileAccess, EmbeddedFilesProvider},
    request_authorization::RequestLockProvider,
    topology::{EcuStateResetScope, EcuTopologyEntry},
};
use tokio::{
    sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

mod authentication;
pub mod coordinator;
mod data_transfer;
mod dtc;
mod functional_group;
mod query;
mod security;
mod session;
pub mod state_coordinator;
mod tester_present;
mod transport;
mod types;
mod variant;

pub(crate) use variant::VariantReadyEcu;

#[cfg(test)]
mod test_helpers;

pub use state_coordinator::EcuStateCoordinator;
use types::{EcuDataTransfer, EcuIdentifier, ResetTask, TesterPresentTaskId};

use crate::tester_present::TesterPresentTask;

// todo: what timeout should we use to wait till the ecu is 'free'?
const PERMIT_AQUISITION_TIMEOUT: Duration = Duration::from_secs(10);

async fn request_permits(
    registry: &Mutex<HashMap<String, Arc<Semaphore>>>,
    mut keys: Vec<String>,
) -> Result<Box<[OwnedSemaphorePermit]>, DiagServiceError> {
    keys.sort_unstable();
    keys.dedup();

    tokio::time::timeout(PERMIT_AQUISITION_TIMEOUT, async {
        let semaphores = {
            let mut registry = registry.lock().await;
            keys.into_iter()
                .map(|key| {
                    Arc::clone(
                        registry
                            .entry(key)
                            .or_insert_with(|| Arc::new(Semaphore::new(1))),
                    )
                })
                .collect::<Vec<_>>()
        };

        let mut permits = Vec::with_capacity(semaphores.len());
        for semaphore in semaphores {
            permits.push(semaphore.acquire_owned().await.map_err(|_| {
                DiagServiceError::ResourceError("Request gate was closed".to_owned())
            })?);
        }
        Ok(permits.into_boxed_slice())
    })
    .await
    .map_err(|_| DiagServiceError::Timeout)?
}

/// Lifecycle of the variant-detection listener. The receiver is owned by at most
/// one of these states at any time.
enum ListenerState {
    /// Not running. The receiver is parked until the next initialization. It is
    /// deferred rather than spawned in [`UdsManager::new`] so no VAM-triggered
    /// detection runs before an authorized activation.
    Stopped(VariantDetectionReceiver),
    /// Running. The task hands the receiver back when canceled, so the next
    /// initialization can resume reading from the same channel rather than
    /// losing queued discoveries.
    Running {
        cancel: CancellationToken,
        task: JoinHandle<VariantDetectionReceiver>,
    },
    /// The receiver was discarded or lost, so the listener cannot be restarted.
    Closed,
}

/// Variant-detection listener lifecycle together with the activity it produces.
#[derive(Clone)]
struct VariantDetectionState {
    listener: Arc<Mutex<ListenerState>>,
    /// Counts running detections, see [`VariantDetectionActivity`].
    activity: VariantDetectionActivity,
}

impl VariantDetectionState {
    fn new(receiver: VariantDetectionReceiver) -> Self {
        Self {
            listener: Arc::new(Mutex::new(ListenerState::Stopped(receiver))),
            activity: VariantDetectionActivity::new(),
        }
    }
}

enum ReceiverRetention {
    /// Keep the receiver when the listener may be restarted later.
    Keep,
    /// Discard the receiver when the listener will not be restarted.
    Discard,
}

/// [`EcuData`](cda_interfaces::ecu_data::EcuData) as used by the UDS layer.
pub type VehicleEcuData<T> = cda_interfaces::ecu_data::EcuData<T, EcuStateCoordinator>;

pub(crate) struct ResolvedEcu<'a, T> {
    data: &'a VehicleEcuData<T>,
    name: &'a str,
    ecu: &'a RwLock<T>,
}

impl<'a, T> ResolvedEcu<'a, T> {
    #[must_use]
    pub(crate) fn data(&self) -> &'a VehicleEcuData<T> {
        self.data
    }

    #[must_use]
    pub(crate) fn name(&self) -> &'a str {
        self.name
    }
}

impl<T> Deref for ResolvedEcu<'_, T> {
    type Target = RwLock<T>;

    fn deref(&self) -> &Self::Target {
        self.ecu
    }
}

/// Creates UDS state with installation authority exposed only as opaque traits.
///
/// Returns the read-only runtime view of the database-derived state and the
/// opaque authority to replace it, retained by update wiring.
#[must_use]
pub fn prepare_ecu_data<T: UdsEcuDb>(
    data: VehicleEcuData<T>,
) -> (
    Reloadable<VehicleEcuData<T>>,
    Arc<dyn ReloadComponent<VehicleEcuData<T>>>,
) {
    let reloader = Arc::new(cda_interfaces::ReloadableOwner::new(data));
    (
        reloader.reader(),
        reloader as Arc<dyn ReloadComponent<VehicleEcuData<T>>>,
    )
}

/// Runtime UDS API with read-only reload state.
pub struct UdsManager<S: EcuGateway, T: UdsEcuDb> {
    ecu_data: Reloadable<VehicleEcuData<T>>,
    gateway: Arc<S>,
    data_transfers: Arc<Mutex<HashMap<EcuIdentifier, EcuDataTransfer>>>,
    ecu_semaphores: Arc<Mutex<HashMap<String, Arc<Semaphore>>>>,
    /// Single source of truth for tester-present state: one entry per
    /// `(type, ecu)`, either actively running or suspended while
    /// communication is disabled. See [`TesterPresentTask`].
    tester_present_tasks: Arc<RwLock<HashMap<TesterPresentTaskId, TesterPresentTask>>>,
    /// Pending session resets, one per ECU. See [`ResetTask`].
    session_reset_tasks: Arc<RwLock<HashMap<EcuIdentifier, ResetTask>>>,
    /// Pending security-access resets, one per ECU. See [`ResetTask`].
    security_reset_tasks: Arc<RwLock<HashMap<EcuIdentifier, ResetTask>>>,
    /// Pending deAuthenticate after `mode_expiration`, one per ECU. See [`ResetTask`].
    authentication_reset_tasks: Arc<RwLock<HashMap<EcuIdentifier, ResetTask>>>,
    request_lock_provider: Arc<dyn RequestLockProvider>,
    communication_access: Arc<dyn CommunicationAccess>,
    /// Configured retry hint surfaced on [`DiagServiceError::CommunicationNotReady`].
    communication_retry_after: Duration,
    variant_detection: VariantDetectionState,
}

impl<S: EcuGateway, T: UdsEcuDb> UdsManager<S, T> {
    async fn request_ecu_permits(
        &self,
        keys: Vec<String>,
    ) -> Result<Box<[OwnedSemaphorePermit]>, DiagServiceError> {
        request_permits(&self.ecu_semaphores, keys).await
    }

    /// The persistent gateway used by this manager.
    fn gateway(&self) -> &S {
        &self.gateway
    }

    /// Resolves an ECU out of vehicle data the caller already holds.
    ///
    /// Borrowed from `data`, so the caller's read guard covers this ECU for the
    /// whole operation and a runtime update cannot replace it mid-request.
    fn resolve_ecu<'a>(
        data: &'a VehicleEcuData<T>,
        ecu_name: &str,
    ) -> Result<ResolvedEcu<'a, T>, DiagServiceError> {
        let (name, ecu) = data
            .ecus()
            .get_key_value(ecu_name)
            .ok_or_else(|| DiagServiceError::NotFound(format!("ECU {ecu_name} not found")))?;
        Ok(ResolvedEcu { data, name, ecu })
    }

    fn db_lookup<'a>(
        data: &'a VehicleEcuData<T>,
        ecu_name: &str,
    ) -> Result<&'a RwLock<T>, DiagServiceError> {
        Ok(Self::resolve_ecu(data, ecu_name)?.ecu)
    }

    /// The functional-description database of vehicle data the caller already
    /// holds, so both halves come from the same load.
    fn functional_db_lookup(data: &VehicleEcuData<T>) -> Result<&RwLock<T>, DiagServiceError> {
        Self::db_lookup(data, data.functional_description_database())
    }

    /// Requires diagnostic communication to be enabled before sending a UDS
    /// request. Otherwise, requests activation when permitted by `init_mode`
    /// and immediately returns [`DiagServiceError::CommunicationNotReady`].
    ///
    /// The returned guard must be held for the duration of the send.
    ///
    /// # Constraints
    ///
    /// Must not be called from [`UdsManager::detect_variant`] or anything it
    /// invokes, including [`UdsManager::send_without_variant_guard`], because
    /// variant detection runs before communication reaches the enabled state.
    ///
    /// # Errors
    ///
    /// Returns [`DiagServiceError::CommunicationNotReady`] when communication
    /// is not currently enabled.
    pub(crate) fn acquire_communication_guard(
        &self,
    ) -> Result<CommunicationGuard, DiagServiceError> {
        if let Ok(guard) = self.communication_access.acquire() {
            return Ok(guard);
        }
        self.communication_access
            .request_activate(ActivationCause::DiagnosticRequest);
        Err(self.build_communication_not_ready_err("Communication is not currently enabled"))
    }

    /// Builds a [`DiagServiceError::CommunicationNotReady`] carrying this
    /// manager's configured retry hint.
    pub(crate) fn build_communication_not_ready_err(
        &self,
        message: impl Into<String>,
    ) -> DiagServiceError {
        DiagServiceError::CommunicationNotReady {
            message: message.into(),
            retry_after: self.communication_retry_after,
        }
    }
}

impl<S: EcuGateway, T: EcuManager> UdsManager<S, T> {
    /// Creates the runtime manager from read-only ECU state.
    pub fn new(
        gateway: Arc<S>,
        data: Reloadable<VehicleEcuData<T>>,
        variant_detection_receiver: VariantDetectionReceiver,
        request_lock_provider: Arc<dyn RequestLockProvider>,
        communication_access: Arc<dyn CommunicationAccess>,
        communication_retry_after: Duration,
    ) -> Self {
        Self {
            ecu_data: data,
            gateway,
            data_transfers: Arc::new(Mutex::new(HashMap::new())),
            ecu_semaphores: Arc::new(Mutex::new(HashMap::new())),
            tester_present_tasks: Arc::new(RwLock::new(HashMap::new())),
            session_reset_tasks: Arc::new(RwLock::new(HashMap::new())),
            security_reset_tasks: Arc::new(RwLock::new(HashMap::new())),
            authentication_reset_tasks: Arc::new(RwLock::new(HashMap::new())),
            request_lock_provider,
            communication_access,
            communication_retry_after,
            variant_detection: VariantDetectionState::new(variant_detection_receiver),
        }
    }

    /// Tracker that is idle once no variant detection is queued or running.
    #[must_use]
    pub fn detection_activity(&self) -> &VariantDetectionActivity {
        &self.variant_detection.activity
    }

    /// Resets physical ECUs to `NotTested` (keeping `last_seen`), e.g. before a
    /// full rediscovery. The scope selects which physical ECUs are reset.
    pub async fn reset_ecu_states(&self, scope: EcuStateResetScope)
    where
        T: EcuManager,
    {
        let data = self.ecu_data.read().await;
        for ecu in data.ecus().values() {
            let ecu = ecu.read().await;
            if !ecu.is_physical_ecu() {
                continue;
            }
            let runtime_state = ecu.runtime_state();
            {
                let mut state = cda_interfaces::util::std_ext::lock_write(&runtime_state.ecu_state);
                // Exhaustive, so a new scope has to decide which ECUs it resets.
                let in_scope = match scope {
                    EcuStateResetScope::AssumedOnlineOnly => {
                        state.connectivity == Connectivity::AssumedOnline
                    }
                    EcuStateResetScope::AllPhysical => true,
                };
                if !in_scope {
                    continue;
                }
                *state = cda_interfaces::EcuState::default();
            }
            runtime_state.publish_variant_state(cda_interfaces::VariantState::NotTested);
        }
    }

    /// Snapshot of all physical ECUs for topology persistence.
    pub async fn ecu_topology_entries(&self) -> Vec<EcuTopologyEntry>
    where
        T: EcuManager,
    {
        let mut entries = Vec::new();
        let data = self.ecu_data.read().await;
        for (name, ecu) in data.ecus() {
            let ecu = ecu.read().await;
            if !ecu.is_physical_ecu() {
                continue;
            }
            entries.push(EcuTopologyEntry {
                name: name.clone(),
                logical_address: ecu.logical_address(),
                gateway_address: ecu.logical_gateway_address(),
                state: ecu.ecu_status(),
                runtime_state: ecu.runtime_state(),
            });
        }
        entries
    }

    /// Stops a running listener, then either drops its receiver or drains and
    /// retains it for the next initialization, which preserves the channel held
    /// by long-lived senders. A listener that is not running is left unchanged.
    async fn stop_variant_detection_listener(&self, receiver_retention: ReceiverRetention) {
        let mut state = self.variant_detection.listener.lock().await;
        *state = match std::mem::replace(&mut *state, ListenerState::Closed) {
            ListenerState::Running { cancel, task } => {
                cancel.cancel();
                match task.await {
                    Ok(mut receiver) if matches!(receiver_retention, ReceiverRetention::Keep) => {
                        while receiver.try_recv().is_ok() {}
                        ListenerState::Stopped(receiver)
                    }
                    Ok(_) => ListenerState::Closed,
                    Err(error) => {
                        tracing::error!(%error, "Variant detection listener failed during shutdown");
                        ListenerState::Closed
                    }
                }
            }
            other => other,
        };
    }

    /// Aborts the session-, security-access- and authentication-reset tasks and
    /// waits for each to unwind.
    async fn abort_reset_tasks(&self) {
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();
        for reset_tasks in [
            &self.session_reset_tasks,
            &self.security_reset_tasks,
            &self.authentication_reset_tasks,
        ] {
            tasks.extend(
                reset_tasks
                    .write()
                    .await
                    .drain()
                    .filter_map(|(_, task)| task.into_scheduled()),
            );
        }
        Self::abort_and_await(tasks).await;
    }

    /// Aborts each task and waits for it to unwind, so the caller returns only
    /// once nothing it owned is still running.
    ///
    /// Callers drain their task maps into `tasks` and release the map guards
    /// before calling: awaiting a task while still holding a guard it needs on
    /// the way out would deadlock.
    async fn abort_and_await(tasks: Vec<JoinHandle<()>>) {
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
    }

    /// Send a diagnostic service by its request prefix, looking up the service definition
    /// in the MDD database and encoding JSON parameters according to the
    /// service's parameter definitions.
    ///
    /// This method resolves the matching service definition(s) from the supplied
    /// request prefix via
    /// `lookup_diagcomms_by_request_prefix` (matching against coded constant
    /// parameters in the MDD database), and sends the first match with the
    /// provided parameters encoded through `create_uds_payload`.
    ///
    /// The `service_bytes` prefix starts with the service ID and may include
    /// additional bytes. This allows services that
    /// use coded constant parameters (e.g., specific DID values) to be
    /// resolved by matching the exact byte sequence.
    ///
    /// # Errors
    /// Returns `DiagServiceError` if the service is not found or if the
    /// request fails.
    ///
    /// # Example
    /// ```ignore
    /// // ReadDataByIdentifier DID 0xF190
    /// uds.send_by_sid(
    ///     "ECU_NAME",
    ///     &[0x22, 0xF1, 0x90],               // SID and DID bytes
    ///     &security_plugin,
    ///     HashMap::from([("did".into(), json!(0xF190))]),
    ///     true,
    /// ).await?;
    /// ```
    pub async fn send_by_sid(
        &self,
        ecu_name: &str,
        service_bytes: &[u8],
        security_plugin: &DynamicPlugin,
        params: HashMap<String, serde_json::Value>,
        map_to_json: bool,
    ) -> Result<<T as cda_interfaces::PayloadDecoder>::Response, DiagServiceError> {
        let communication_guard = self.acquire_communication_guard()?;
        // Look up the service definition in the MDD database using the same
        // approach as lookup_diagcomms_by_request_prefix - matches against
        // coded constant parameter values in the database.
        let data = self.ecu_data.read().await;
        let ecu = self
            .uds_ecu_variant_detection_concluded(&data, ecu_name)
            .await?;
        let services = ecu
            .read()
            .await
            .lookup_diagcomms_by_request_prefix(service_bytes)?;

        let diag_comm = services.into_iter().next().ok_or_else(|| {
            DiagServiceError::NotFound(format!(
                "No diagnostic service found matching request prefix: {service_bytes:02X?}"
            ))
        })?;

        self.send_service(
            &communication_guard,
            &ecu,
            diag_comm,
            security_plugin,
            Some(UdsPayloadData::ParameterMap(params, BinaryEncoding::Hex)),
            map_to_json,
        )
        .await
    }

    /// Send a diagnostic service by its SID and name, looking up the service
    /// definition via `lookup_service_by_sid_and_name` and encoding JSON
    /// parameters according to the service's parameter definitions.
    ///
    /// This method performs prefix/suffix matching on the service short name
    /// in the MDD database using the `database_naming_convention` settings.
    /// The `name` argument is matched against the trimmed short name of all
    /// services with the given `service_id`.
    ///
    ///
    /// # Errors
    /// Returns `DiagServiceError` if the service is not found or if the
    /// request fails.
    ///
    /// # Example
    /// ```ignore
    /// // PeriodicReadDID matching name "myReadService" with SID 0xBB
    /// uds.send_by_sid_and_name(
    ///     "ECU_NAME",
    ///     0xBB,                              // SID
    ///     "myReadService",                   // name to match
    ///     &security_plugin,
    ///     HashMap::from([("did".into(), json!(0xF190))]),
    ///     true,
    /// ).await?;
    /// ```
    pub async fn send_by_sid_and_name(
        &self,
        ecu_name: &str,
        service_id: u8,
        name: &str,
        security_plugin: &DynamicPlugin,
        params: HashMap<String, serde_json::Value>,
        map_to_json: bool,
    ) -> Result<<T as cda_interfaces::PayloadDecoder>::Response, DiagServiceError> {
        let communication_guard = self.acquire_communication_guard()?;
        let data = self.ecu_data.read().await;
        let ecu = self
            .uds_ecu_variant_detection_concluded(&data, ecu_name)
            .await?;
        let diag_comm = ecu
            .read()
            .await
            .lookup_service_by_sid_and_name(service_id, name, None)?;

        self.send_service(
            &communication_guard,
            &ecu,
            diag_comm,
            security_plugin,
            // Programmatic callers provide binary values hex coded.
            Some(UdsPayloadData::ParameterMap(params, BinaryEncoding::Hex)),
            map_to_json,
        )
        .await
    }
}

impl<S: EcuGateway, T: UdsEcuDb> Clone for UdsManager<S, T> {
    fn clone(&self) -> Self {
        Self {
            ecu_data: self.ecu_data.clone(),
            gateway: Arc::clone(&self.gateway),
            data_transfers: Arc::clone(&self.data_transfers),
            ecu_semaphores: Arc::clone(&self.ecu_semaphores),
            tester_present_tasks: Arc::clone(&self.tester_present_tasks),
            session_reset_tasks: Arc::clone(&self.session_reset_tasks),
            security_reset_tasks: Arc::clone(&self.security_reset_tasks),
            authentication_reset_tasks: Arc::clone(&self.authentication_reset_tasks),
            request_lock_provider: Arc::clone(&self.request_lock_provider),
            communication_access: Arc::clone(&self.communication_access),
            communication_retry_after: self.communication_retry_after,
            variant_detection: self.variant_detection.clone(),
        }
    }
}

#[async_trait::async_trait]
impl<S: EcuGateway, T: EcuManager> cda_interfaces::Shutdown for UdsManager<S, T> {
    async fn shutdown(&self) {
        self.stop_variant_detection_listener(ReceiverRetention::Discard)
            .await;
        self.abort_reset_tasks().await;
        // Drained into a local, and the guards released, before awaiting:
        // a task that touches one of these maps while unwinding would
        // otherwise deadlock against the guard held here.
        let mut tasks: Vec<JoinHandle<()>> = self
            .tester_present_tasks
            .write()
            .await
            .drain()
            .filter_map(|(_, task)| task.into_running())
            .collect();
        tasks.extend(
            self.data_transfers
                .lock()
                .await
                .drain()
                .map(|(_, t)| t.task),
        );
        Self::abort_and_await(tasks).await;
    }
}

impl<S: EcuGateway, T: EcuManager> UdsEcu for UdsManager<S, T> {}

impl<S: EcuGateway, T: EcuManager + EmbeddedFileAccess> EmbeddedFilesProvider for UdsManager<S, T> {
    type Files = T::Files;

    async fn embedded_files(&self, ecu_name: &str) -> Result<Arc<T::Files>, DiagServiceError> {
        let data = self.ecu_data.read().await;
        let files = Self::db_lookup(&data, ecu_name)?
            .read()
            .await
            .embedded_files();
        Ok(files)
    }
}

impl<S: EcuGateway, T: EcuManager> SchemaProvider for UdsManager<S, T> {
    async fn schema_for_request(
        &self,
        ecu: &str,
        service: &DiagComm,
    ) -> Result<SchemaDescription, DiagServiceError> {
        let data = self.ecu_data.read().await;
        let ecu = self.uds_ecu_variant_detection_concluded(&data, ecu).await?;
        ecu.read().await.schema_for_request(service).await
    }

    async fn schema_for_responses(
        &self,
        ecu: &str,
        service: &DiagComm,
    ) -> Result<SchemaDescription, DiagServiceError> {
        let data = self.ecu_data.read().await;
        let ecu = self.uds_ecu_variant_detection_concluded(&data, ecu).await?;
        ecu.read().await.schema_for_responses(service).await
    }

    async fn schema_for_fg_request(
        &self,
        service: &DiagComm,
        functional_group_name: &str,
    ) -> Result<SchemaDescription, DiagServiceError> {
        let data = self.ecu_data.read().await;
        Self::functional_db_lookup(&data)?
            .read()
            .await
            .schema_for_fg_request(service, functional_group_name)
            .await
    }
}

#[cfg(test)]
mod request_gate_tests {
    use std::{sync::Arc, time::Duration};

    use cda_interfaces::HashMap;
    use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};

    use super::request_permits;

    fn registry(keys: &[&str]) -> Arc<Mutex<HashMap<String, Arc<Semaphore>>>> {
        Arc::new(Mutex::new(
            keys.iter()
                .map(|key| ((*key).to_owned(), Arc::new(Semaphore::new(1))))
                .collect(),
        ))
    }

    async fn semaphore(
        registry: &Mutex<HashMap<String, Arc<Semaphore>>>,
        key: &str,
    ) -> Arc<Semaphore> {
        Arc::clone(registry.lock().await.get(key).expect("gate must exist"))
    }

    #[tokio::test]
    async fn duplicate_keys_acquire_one_permit() {
        let registry = registry(&["same"]);
        let permits = request_permits(&registry, vec!["same".to_owned(), "same".to_owned()])
            .await
            .expect("duplicate request keys should acquire successfully");

        assert_eq!(permits.len(), 1);
        assert_eq!(semaphore(&registry, "same").await.available_permits(), 0);
        drop(permits);
        assert_eq!(semaphore(&registry, "same").await.available_permits(), 1);
    }

    #[tokio::test]
    async fn reverse_key_order_does_not_deadlock() {
        let registry = registry(&["a", "b"]);
        let first = request_permits(&registry, vec!["b".to_owned(), "a".to_owned()])
            .await
            .expect("first request should acquire permits");
        let second_registry = Arc::clone(&registry);
        let second = tokio::spawn(async move {
            request_permits(&second_registry, vec!["a".to_owned(), "b".to_owned()]).await
        });

        drop(first);
        tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .expect("reverse-order request must not deadlock")
            .expect("request task must complete")
            .expect("request should acquire permits after release");
    }

    #[tokio::test]
    async fn overlapping_key_sets_serialize() {
        let registry = registry(&["a", "b", "c"]);
        let first = request_permits(&registry, vec!["a".to_owned(), "b".to_owned()])
            .await
            .expect("first request should acquire permits");
        let second_registry = Arc::clone(&registry);
        let (acquired_tx, mut acquired_rx) = mpsc::channel(1);
        let second = tokio::spawn(async move {
            let permits = request_permits(&second_registry, vec!["b".to_owned(), "c".to_owned()])
                .await
                .expect("second request should acquire permits");
            acquired_tx
                .send(())
                .await
                .expect("receiver must remain open");
            permits
        });

        tokio::task::yield_now().await;
        assert!(matches!(
            acquired_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        drop(first);
        acquired_rx
            .recv()
            .await
            .expect("second request must proceed");
        second.await.expect("request task must complete");
    }

    #[tokio::test]
    async fn disjoint_key_sets_run_concurrently() {
        let registry = registry(&["a", "b"]);
        let first = request_permits(&registry, vec!["a".to_owned()])
            .await
            .expect("first request should acquire its gate");

        let second = request_permits(&registry, vec!["b".to_owned()]);
        let second = tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .expect("disjoint request should not wait")
            .expect("disjoint request should acquire its gate");

        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
    }

    #[tokio::test]
    async fn cancellation_releases_partially_acquired_permits() {
        let registry = registry(&["a", "b"]);
        let blocked_gate = semaphore(&registry, "b")
            .await
            .acquire_owned()
            .await
            .expect("gate must be open");
        let request_registry = Arc::clone(&registry);
        let (started_tx, started_rx) = oneshot::channel();
        let request = tokio::spawn(async move {
            started_tx.send(()).expect("receiver must remain open");
            request_permits(&request_registry, vec!["b".to_owned(), "a".to_owned()]).await
        });
        started_rx.await.expect("request must start");

        let first_gate = semaphore(&registry, "a").await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while first_gate.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("request should acquire first sorted gate");

        request.abort();
        let _ = request.await;
        assert_eq!(first_gate.available_permits(), 1);
        drop(blocked_gate);
    }
}
