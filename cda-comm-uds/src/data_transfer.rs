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

use std::sync::Arc;

use async_trait::async_trait;
use cda_interfaces::{
    DiagComm, DiagServiceError, DynamicPlugin, EcuGateway, EcuManager, FlashTransferStartParams,
    HashMap, ServicePayload, UdsDataTransfer, UdsTransport,
    datatypes::{
        DataTransferError, DataTransferErrorCause, DataTransferMetaData, DataTransferStatus,
    },
    diagservices::{DiagServiceResponse, DiagServiceResponseType, MappedNRC, UdsPayloadData},
    dlt_ctx, service_ids, spawn_named,
};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt, BufReader},
    sync::{Mutex, watch},
};
use tracing::Instrument as _;

use crate::{UdsManager, types::EcuDataTransfer};

impl<S: EcuGateway, T: EcuManager> UdsManager<S, T> {
    /// Sends `length` bytes from `reader` in `TransferData` blocks. Runs in the
    /// `flash_transfer` span created by [`UdsDataTransfer::ecu_flash_transfer_start`].
    async fn transfer_ecu_data(
        &self,
        ecu_name: &str,
        length: u64,
        request: DiagComm,
        status_sender: watch::Sender<bool>,
        mut reader: BufReader<File>,
    ) {
        let (mut buffer, mut remaining_bytes, block_size, mut next_block_sequence_counter) = {
            let mut lock = self.data_transfers.lock().await;
            let Some(transfer) = lock.get_mut(ecu_name) else {
                tracing::error!("No transfer found, cannot start data transfer");
                return;
            };
            transfer.meta_data.status = DataTransferStatus::Running;
            (
                vec![0; transfer.meta_data.blocksize],
                length,
                transfer.meta_data.blocksize,
                transfer.meta_data.next_block_sequence_counter,
            )
        };

        tracing::info!(
            bytes = length,
            block_size,
            first_block = %format_args!("{next_block_sequence_counter:#04X}"),
            "Flash transfer started"
        );
        let start = std::time::Instant::now();
        let mut blocks: u64 = 0;

        // we do not want to check the service or the pre-send authorization on every block,
        // both are checked once before transfer_ecu_data is called
        let void_plugin: DynamicPlugin = Box::new(());
        while remaining_bytes > 0 {
            let Some(remaining_as_usize) = remaining_bytes.try_into().ok() else {
                set_transfer_aborted(
                    ecu_name,
                    &self.data_transfers,
                    internal_error(None, "Remaining bytes overflowed usize"),
                    &status_sender,
                )
                .await;
                break;
            };

            let bytes_to_read = block_size.min(remaining_as_usize);

            let Some(buffer_slice) = buffer.get_mut(..bytes_to_read) else {
                set_transfer_aborted(
                    ecu_name,
                    &self.data_transfers,
                    internal_error(
                        Some(next_block_sequence_counter),
                        "Buffer slice out of bounds",
                    ),
                    &status_sender,
                )
                .await;
                break;
            };

            if let Err(e) = reader.read_exact(buffer_slice).await {
                set_transfer_aborted(
                    ecu_name,
                    &self.data_transfers,
                    internal_error(
                        Some(next_block_sequence_counter),
                        &format!("Failed to read the flash file: {e}"),
                    ),
                    &status_sender,
                )
                .await;
                break;
            }

            let mut buf = Vec::with_capacity(
                /*block sequence counter*/ 1usize.saturating_add(bytes_to_read),
            );
            buf.push(next_block_sequence_counter);

            let Some(buffer_data) = buffer.get(..bytes_to_read) else {
                set_transfer_aborted(
                    ecu_name,
                    &self.data_transfers,
                    internal_error(
                        Some(next_block_sequence_counter),
                        "Buffer slice out of bounds",
                    ),
                    &status_sender,
                )
                .await;
                break;
            };
            buf.extend_from_slice(buffer_data);

            let uds_payload = UdsPayloadData::Raw(buf);
            let result = self
                .send(
                    ecu_name,
                    request.clone(),
                    &void_plugin,
                    Some(uds_payload),
                    // the positive response only echoes the block sequence counter, mapping
                    // its parameters to JSON for every block is wasted time
                    false,
                )
                .await;
            // NRC 0x78 (responsePending), 0x21 (busyRepeatRequest) and 0x94
            // (temporarilyNotAvailable) never reach this point: the transport keeps waiting or
            // resends the same block (same block sequence counter) within their com param
            // limits. A positive response echoing a different block sequence counter is
            // discarded by the transport as not belonging to this request. Every other
            // negative response means the ECU rejected the block.
            if let Some(abort_error) = match result {
                Err(e) => Some(communication_error(next_block_sequence_counter, e)),
                Ok(response) if response.response_type() == DiagServiceResponseType::Negative => {
                    Some(negative_response_error(
                        next_block_sequence_counter,
                        &response,
                    ))
                }
                Ok(_) => None,
            } {
                set_transfer_aborted(ecu_name, &self.data_transfers, abort_error, &status_sender)
                    .await;
                break;
            }

            {
                let mut lock = self.data_transfers.lock().await;
                let Some(transfer) = lock.get_mut(ecu_name) else {
                    tracing::error!("No transfer found, cannot update data transfer");
                    return;
                };

                next_block_sequence_counter = next_block_sequence_counter.wrapping_add(1);
                blocks = blocks.saturating_add(1);
                transfer.meta_data.next_block_sequence_counter = next_block_sequence_counter;
                transfer.meta_data.acknowledged_bytes = transfer
                    .meta_data
                    .acknowledged_bytes
                    .saturating_add(bytes_to_read as u64);

                remaining_bytes = remaining_bytes.saturating_sub(bytes_to_read as u64);
                if remaining_bytes == 0 {
                    set_transfer_finished(transfer, &status_sender);
                    tracing::info!(
                        bytes = length,
                        blocks,
                        duration = ?start.elapsed(),
                        "Flash transfer finished"
                    );
                }
            }
        }
    }
}

/// Marks `transfer` as finished and signals its end.
fn set_transfer_finished(transfer: &mut EcuDataTransfer, sender: &watch::Sender<bool>) {
    transfer.meta_data.status = DataTransferStatus::Finished;
    if let Err(e) = sender.send(true) {
        tracing::error!(error = ?e, "Failed to send data transfer completion signal");
    }
}

/// Marks the transfer of `ecu_name` as aborted with `error` and signals its end.
async fn set_transfer_aborted(
    ecu_name: &str,
    transfers: &Arc<Mutex<HashMap<String, EcuDataTransfer>>>,
    error: DataTransferError,
    sender: &watch::Sender<bool>,
) {
    tracing::warn!(reason = %error.message, "Flash transfer aborted");
    if let Some(dt) = transfers.lock().await.get_mut(ecu_name) {
        dt.meta_data.status = DataTransferStatus::Aborted;
        dt.meta_data.error = Some(vec![error]);
    }
    if let Err(e) = sender.send(true) {
        tracing::error!(error = ?e, "Failed to send data transfer aborted signal");
    }
}

// Messages of errors that are not a negative response start with "Failed to read data: ",
// which clients use to tell them apart from an ECU rejecting a block, e.g. to retry the
// transfer from the last acknowledged block.
const FAILED_TO_READ_DATA: &str = "Failed to read data";

fn block_prefix(block_sequence_counter: Option<u8>) -> String {
    block_sequence_counter
        .map(|bsc| format!("block {bsc:#04X}: "))
        .unwrap_or_default()
}

/// Error for a failure of the CDA itself, e.g. reading the flash file.
fn internal_error(block_sequence_counter: Option<u8>, reason: &str) -> DataTransferError {
    DataTransferError {
        message: format!(
            "{FAILED_TO_READ_DATA}: {}{reason}",
            block_prefix(block_sequence_counter)
        ),
        cause: DataTransferErrorCause::Internal,
        block_sequence_counter,
    }
}

/// Error for a block whose request or response failed, e.g. with a timeout.
fn communication_error(block_sequence_counter: u8, error: DiagServiceError) -> DataTransferError {
    DataTransferError {
        message: format!(
            "{FAILED_TO_READ_DATA}: {}{error}",
            block_prefix(Some(block_sequence_counter))
        ),
        cause: DataTransferErrorCause::Communication(error),
        block_sequence_counter: Some(block_sequence_counter),
    }
}

/// Error for a block the ECU answered with a negative response.
fn negative_response_error<R: DiagServiceResponse>(
    block_sequence_counter: u8,
    response: &R,
) -> DataTransferError {
    let (sid, nrc, description) = match response.as_nrc() {
        Ok(MappedNRC {
            code,
            description,
            sid,
        }) => (sid, code, description),
        Err(_) => (None, None, None),
    };
    let message = match (nrc, &description) {
        (Some(nrc), Some(description)) => format!(
            "ECU rejected block {block_sequence_counter:#04X} with NRC {nrc:#04X} ({description})"
        ),
        (Some(nrc), None) => {
            format!("ECU rejected block {block_sequence_counter:#04X} with NRC {nrc:#04X}")
        }
        (None, _) => format!(
            "ECU rejected block {block_sequence_counter:#04X} with negative response {:02X?}",
            response.get_raw()
        ),
    };
    DataTransferError {
        message,
        cause: DataTransferErrorCause::NegativeResponse {
            sid,
            nrc,
            description,
        },
        block_sequence_counter: Some(block_sequence_counter),
    }
}

/// Representative `TransferData` frame used to authorize a whole flash transfer up front.
///
/// Every block of the transfer starts with the `TransferData` SID followed by the block sequence
/// counter, so these bytes are a prefix of each real frame.
fn transfer_data_probe(
    source_address: u16,
    target_address: u16,
    block_sequence_counter: u8,
) -> ServicePayload {
    ServicePayload {
        data: vec![service_ids::TRANSFER_DATA, block_sequence_counter],
        source_address,
        target_address,
        new_session: None,
        new_security: None,
    }
}

#[async_trait]
impl<S: EcuGateway, T: EcuManager> UdsDataTransfer for UdsManager<S, T> {
    async fn ecu_flash_transfer_start(
        &self,
        ecu_name: &str,
        func_class_name: &str,
        security_plugin: &DynamicPlugin,
        parameters: FlashTransferStartParams<'_>,
    ) -> Result<(), DiagServiceError> {
        let communication_guard = self.acquire_communication_guard()?;
        let data = self.ecu_data.read().await;
        let ecu = self
            .uds_ecu_variant_detection_concluded(&data, ecu_name)
            .await?;

        let FlashTransferStartParams {
            file_path,
            offset,
            length,
            owner,
            transfer_meta_data,
        } = parameters;

        if length == 0 {
            return Err(DiagServiceError::InvalidRequest(
                "Transfer length must be greater than 0".to_owned(),
            ));
        }

        let file = File::open(file_path).await.map_err(|e| {
            DiagServiceError::InvalidRequest(format!("Failed to open file '{file_path}': {e:?}"))
        })?;

        let flash_file_meta_data = file.metadata().await.map_err(|e| {
            DiagServiceError::InvalidRequest(format!("Failed to get metadata: {e:?}"))
        })?;

        let file_size = flash_file_meta_data.len();
        if file_size < offset.saturating_add(length) {
            return Err(DiagServiceError::InvalidRequest(format!(
                "File size {file_size} is too small for the requested offset {offset} and length \
                 {length}",
            )));
        }

        let mut reader = BufReader::new(file);
        reader
            .seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|e| {
                DiagServiceError::InvalidRequest(format!("Failed to seek to offset in file: {e:?}"))
            })?;

        let request = ecu
            .read()
            .await
            .lookup_service_through_func_class(func_class_name, service_ids::TRANSFER_DATA)?;

        ecu.read()
            .await
            .is_service_allowed(&request, security_plugin)
            .await?;

        // Like the service check above, the pre-send authorization runs once, with the
        // caller's credentials, before the transfer task starts. The blocks themselves are
        // sent with the void plugin as the credentials do not outlive this request.
        // All blocks share the TransferData SID, so one representative frame decides for the
        // whole transfer.
        let (source_address, target_address) = {
            let ecu = ecu.read().await;
            (ecu.tester_address(), ecu.logical_address())
        };
        let first_block = transfer_data_probe(
            source_address,
            target_address,
            transfer_meta_data.next_block_sequence_counter,
        );
        self.authorize_physical_send(&ecu, ecu_name, security_plugin, &first_block)
            .await?;

        let ecu_name = ecu_name.to_owned();
        let ecu_name_clone = ecu_name.clone();

        let (sender, receiver) = watch::channel::<bool>(false);

        // Check-and-insert under a single mutex hold, so concurrent requests for
        // the same ECU are serialized.
        // Note: even if the transfer job is done, data_transfer_exit must be called first.
        let mut transfer_lock = self.data_transfers.lock().await;
        let entry = match transfer_lock.entry(ecu_name_clone) {
            std::collections::hash_map::Entry::Occupied(occupied) => {
                return Err(DiagServiceError::InvalidRequest(format!(
                    "Transfer data already running with id {}",
                    occupied.get().meta_data.id
                )));
            }
            std::collections::hash_map::Entry::Vacant(vacant) => vacant,
        };

        // The transfer outlives the request starting it, so it gets a span of its own, a
        // child of the request span. Its id appears in the paths of the status requests.
        // As leaf span, OpenTelemetry gets no spans per block, see `cda_tracing::LEAF_SPAN_FIELD`.
        let span = tracing::info_span!(
            "flash_transfer",
            ecu_name = %ecu_name,
            transfer = %transfer_meta_data.id,
            otel.leaf = true,
            dlt_context = dlt_ctx!("UDS"),
        );
        let uds = self.clone();
        let transfer_task = spawn_named!(
            &format!("flashtransfer-{ecu_name}"),
            async move {
                uds.transfer_ecu_data(&ecu_name, length, request, sender, reader)
                    .await;
            }
            .instrument(span)
        );

        entry.insert(EcuDataTransfer {
            meta_data: transfer_meta_data,
            owner: owner.to_owned(),
            status_receiver: receiver,
            task: transfer_task,
            _communication_guard: communication_guard,
        });
        Ok(())
    }

    async fn ecu_flash_transfer_exit(
        &self,
        ecu_name: &str,
        id: &str,
        owner: &str,
    ) -> Result<(), DiagServiceError> {
        let mut lock = self.data_transfers.lock().await;
        // A transfer of another owner is reported like a missing one, so callers cannot
        // probe or remove transfers they did not start.
        let transfer = match lock.get(ecu_name) {
            Some(transfer) if transfer.meta_data.id == id && transfer.owner == owner => transfer,
            _ => {
                return Err(DiagServiceError::NotFound(format!(
                    "Data transfer with id {id} not found for ECU {ecu_name}"
                )));
            }
        };

        if !matches!(
            transfer.meta_data.status,
            DataTransferStatus::Aborted | DataTransferStatus::Finished
        ) {
            return Err(DiagServiceError::InvalidRequest(format!(
                "Data transfer with id {id} is currently in status {:?}, cannot exit",
                transfer.meta_data.status,
            )));
        }

        // Now it is safe to remove the transfer from the map
        let mut transfer = lock.remove(ecu_name).ok_or_else(|| {
            DiagServiceError::NotFound(format!(
                "Data transfer for ECU {ecu_name} not found during exit"
            ))
        })?;
        // Release the transfers lock before awaiting; holding it across
        // `.await` would block all other transfers.
        drop(lock);

        if let Err(e) = transfer.status_receiver.changed().await {
            return Err(DiagServiceError::InvalidRequest(format!(
                "Failed to receive data transfer exit signal: {e:?}"
            )));
        }

        transfer.task.await.map_err(|e| {
            DiagServiceError::InvalidRequest(format!("Failed to await data transfer task: {e:?}"))
        })?;
        Ok(())
    }

    async fn ecu_flash_transfer_abort(&self, ecu_name: &str, owner: &str) {
        let task = {
            let mut transfers = self.data_transfers.lock().await;
            let transfer = match transfers.entry(ecu_name.to_owned()) {
                std::collections::hash_map::Entry::Occupied(entry)
                    if entry.get().owner == owner =>
                {
                    entry.remove()
                }
                _ => return,
            };
            // Abort while the map is still locked, so the task cannot pick up a transfer
            // started for this ECU right after the removal.
            transfer.task.abort();
            transfer.task
        };
        // Wait for the task to stop, so no TransferData block is sent after this returns.
        if let Err(e) = task.await
            && !e.is_cancelled()
        {
            tracing::warn!(error = ?e, "Data transfer task for ECU {ecu_name} failed");
        }
        tracing::info!("Aborted data transfer for ECU {ecu_name}");
    }

    async fn ecu_flash_transfer_status(
        &self,
        ecu_name: &str,
    ) -> Result<Vec<DataTransferMetaData>, DiagServiceError> {
        let meta_data = self
            .data_transfers
            .lock()
            .await
            .get(ecu_name)
            .map(|transfer| transfer.meta_data.clone())
            .ok_or_else(|| {
                DiagServiceError::NotFound(format!("No data transfer running for ECU {ecu_name}"))
            })?;

        Ok(vec![meta_data.clone()])
    }

    async fn ecu_flash_transfer_status_id(
        &self,
        ecu_name: &str,
        id: &str,
    ) -> Result<DataTransferMetaData, DiagServiceError> {
        self.ecu_flash_transfer_status(ecu_name)
            .await?
            .into_iter()
            .find(|transfer| transfer.id == id)
            .ok_or_else(|| {
                DiagServiceError::NotFound(format!(
                    "Data transfer with id {id} not found for ECU {ecu_name}"
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use cda_interfaces::datatypes::FaultConfig;
    use cda_plugin_communication_management::lifecycle::enabled_communication_access_for_test;
    use tokio::task::{AbortHandle, JoinHandle};

    use super::*;
    use crate::test_helpers::{TestEcuDb, TestGateway, build_uds_manager, finished_task};

    const ECU: &str = "TestECU";
    const TRANSFER_ID: &str = "transfer-id";
    const OWNER: &str = "owner";

    fn make_manager() -> UdsManager<TestGateway, TestEcuDb> {
        build_uds_manager(
            TestGateway::new(|_, _, _| Ok(finished_task())),
            HashMap::default(),
            FaultConfig::default(),
            enabled_communication_access_for_test(),
        )
        .manager
    }

    /// Registers a transfer owned by [`OWNER`] whose completion signal was already sent,
    /// as the transfer task does on finish or abort.
    async fn insert_transfer(
        manager: &UdsManager<TestGateway, TestEcuDb>,
        status: DataTransferStatus,
        task: JoinHandle<()>,
    ) -> AbortHandle {
        let (sender, receiver) = watch::channel(false);
        sender.send(true).expect("Receiver is alive");
        let abort_handle = task.abort_handle();
        manager.data_transfers.lock().await.insert(
            ECU.to_owned(),
            EcuDataTransfer {
                meta_data: DataTransferMetaData {
                    acknowledged_bytes: 0,
                    blocksize: 1,
                    next_block_sequence_counter: 1,
                    id: TRANSFER_ID.to_owned(),
                    file_id: "file-id".to_owned(),
                    status,
                    error: None,
                },
                owner: OWNER.to_owned(),
                status_receiver: receiver,
                task,
                _communication_guard: manager
                    .communication_access
                    .acquire()
                    .expect("Communication is enabled"),
            },
        );
        abort_handle
    }

    #[test]
    fn probe_is_a_prefix_of_every_transfer_data_block() {
        let probe = transfer_data_probe(0x0E00, 0x1234, 1);
        assert_eq!(probe.data, [service_ids::TRANSFER_DATA, 1]);
        assert_eq!(probe.source_address, 0x0E00);
        assert_eq!(probe.target_address, 0x1234);
        assert!(probe.new_session.is_none() && probe.new_security.is_none());
    }

    #[tokio::test]
    async fn transfer_exit_rejects_foreign_owner_and_unknown_id() {
        let manager = make_manager();
        insert_transfer(
            &manager,
            DataTransferStatus::Finished,
            tokio::spawn(async {}),
        )
        .await;

        for (id, owner) in [(TRANSFER_ID, "other-owner"), ("other-id", OWNER)] {
            assert!(matches!(
                manager.ecu_flash_transfer_exit(ECU, id, owner).await,
                Err(DiagServiceError::NotFound(_))
            ));
        }
        assert!(manager.data_transfers.lock().await.contains_key(ECU));
    }

    #[tokio::test]
    async fn transfer_exit_removes_finished_transfer_of_owner() {
        let manager = make_manager();
        insert_transfer(
            &manager,
            DataTransferStatus::Finished,
            tokio::spawn(async {}),
        )
        .await;

        manager
            .ecu_flash_transfer_exit(ECU, TRANSFER_ID, OWNER)
            .await
            .expect("Owner can exit its finished transfer");
        assert!(!manager.data_transfers.lock().await.contains_key(ECU));
    }

    #[tokio::test]
    async fn transfer_exit_rejects_running_transfer() {
        let manager = make_manager();
        insert_transfer(
            &manager,
            DataTransferStatus::Running,
            tokio::spawn(std::future::pending()),
        )
        .await;

        assert!(matches!(
            manager
                .ecu_flash_transfer_exit(ECU, TRANSFER_ID, OWNER)
                .await,
            Err(DiagServiceError::InvalidRequest(_))
        ));
    }

    #[tokio::test]
    async fn transfer_abort_ignores_transfer_of_other_owner() {
        let manager = make_manager();
        let task = insert_transfer(
            &manager,
            DataTransferStatus::Running,
            tokio::spawn(std::future::pending()),
        )
        .await;

        manager.ecu_flash_transfer_abort(ECU, "other-owner").await;

        assert!(manager.data_transfers.lock().await.contains_key(ECU));
        assert!(!task.is_finished());
        task.abort();
    }

    #[tokio::test]
    async fn transfer_abort_stops_and_removes_running_transfer_of_owner() {
        let manager = make_manager();
        let task = insert_transfer(
            &manager,
            DataTransferStatus::Running,
            tokio::spawn(std::future::pending()),
        )
        .await;

        manager.ecu_flash_transfer_abort(ECU, OWNER).await;

        assert!(!manager.data_transfers.lock().await.contains_key(ECU));
        assert!(task.is_finished());
    }

    #[test]
    fn communication_error_names_the_block_and_keeps_the_cause() {
        let error = communication_error(0x05, DiagServiceError::Timeout);
        assert_eq!(error.message, "Failed to read data: block 0x05: Timeout");
        assert_eq!(error.block_sequence_counter, Some(0x05));
        assert!(matches!(
            error.cause,
            DataTransferErrorCause::Communication(DiagServiceError::Timeout)
        ));
    }

    #[test]
    fn internal_error_with_block() {
        let error = internal_error(Some(0x2A), "Failed to read the flash file: eof");
        assert_eq!(
            error.message,
            "Failed to read data: block 0x2A: Failed to read the flash file: eof"
        );
        assert_eq!(error.block_sequence_counter, Some(0x2A));
        assert!(matches!(error.cause, DataTransferErrorCause::Internal));
    }

    #[test]
    fn internal_error_without_block() {
        let error = internal_error(None, "Remaining bytes overflowed usize");
        assert_eq!(
            error.message,
            "Failed to read data: Remaining bytes overflowed usize"
        );
        assert_eq!(error.block_sequence_counter, None);
        assert!(matches!(error.cause, DataTransferErrorCause::Internal));
    }
}
