/*
 * SPDX-FileCopyrightText: 2025 Copyright (c) Contributors to the Eclipse Foundation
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

import ecu.DTCAndStatusRecord
import ecu.DTCFormatIdentifier
import ecu.DTCSnapshotParameter
import ecu.DTCStatusMask
import ecu.ExtendedDataRecord
import ecu.FaultMemory
import ecu.dtcFaults
import utils.concat
import utils.get24BitInt
import utils.messagePayload
import utils.to24BitByteArray
import utils.toByteArray
import java.nio.ByteBuffer

private val AllAvailableStatusMask =
    DTCStatusMask(
        testFailed = true,
        testFailedThisOperationCycle = true,
        pendingDtc = true,
        confirmedDtc = true,
        testNotCompletedSinceLastClear = true,
        testFailedSinceLastClear = true,
        testNotCompletedThisOperationCycle = true,
        warningIndicatorRequested = true,
    )

fun RequestsData.addDtcRequests() {
    request("14 []", "ClearDiagnosticInformation") {
        val payload = messagePayload()
        val dtcCode = payload.get24BitInt()
        val memory =
            if (payload.hasRemaining()) {
                payload.get()
            } else {
                null
            }
        // ISO-14229-1, D.1
        // 0xFFFFFF means delete all groups
        val cleanupAll = dtcCode == 0xFFFFFF
        FaultMemory.entries
            .filter { memory == null || it.memory == memory }
            .forEach { entry ->
                val dtcFaults = ecu.dtcFaults(entry)
                if (cleanupAll) {
                    dtcFaults.clear()
                    ecu.logger.info("Removed all DTCs for memory ${entry.memory}")
                } else {
                    if (dtcFaults.remove(dtcCode) != null) {
                        ecu.logger.info("DTC ${dtcCode.toString(16)} removed")
                    } else {
                        ecu.logger.info("DTC ${dtcCode.toString(16)} couldn't be removed (not present)")
                    }
                }
            }
        ack()
    }

    request("19 01 []", "ReadDTCInformation_NumberByStatusMask") {
        val statusMask = DTCStatusMask.parse(messagePayload())
        val faults = ecu.dtcFaults(FaultMemory.Standard).values.filter { it.status.matches(statusMask) }
        val response =
            ReadDtcNumberOfDTCByStatusMaskResponse(
                availabilityStatusMask = AllAvailableStatusMask,
                dtcCount = faults.size.toUShort(),
            )
        ack(response.asByteArray)
    }

    request("19 02 []", "ReadDTCInformation_DTCByStatusMask") {
        val request = DTCStatusMask.parse(messagePayload())
        val faults = ecu.dtcFaults(FaultMemory.Standard).values.filter { it.status.matches(request) }
        ecu.logger.info("Reporting ${faults.size} DTCs for status mask: ${request.asByte.toString(16)}")

        val response =
            ReadDtcDTCByStatusMaskResponse(
                // all fields are available
                availabilityStatusMask = AllAvailableStatusMask,
                records = faults.map { it.toDTCAndStatusRecord() },
            )

        ack(response.asByteArray)
    }

    request("19 17 []", "User_Fault_Memory_ReportDTCByStatusMask") {
        val request = UserFaultMemReportDTCByStatusMaskRequest.parse(messagePayload())
        val faults = ecu.dtcFaults(FaultMemory.UserMem).values.filter { it.status.matches(request.statusMask) }

        val response =
            UserFaultMemReportDTCByStatusMaskResponse(
                memorySelection = request.memorySelection,
                //          Status Availability Mask with all bits set to true, meaning all bit are supported by this ECU
                availabilityStatusMask = AllAvailableStatusMask,
                records = faults.map { it.toDTCAndStatusRecord() },
            )
        ack(response.asByteArray)
    }

    request("19 04 []", "ReadDTCInformation_ReportDTCSnapshotRecordByDTCNbr") {
        val request = ReadDtcDTCWithSnapshotRecordByDTCNbrRequest.parse(messagePayload())

        val fault = ecu.dtcFaults(FaultMemory.Standard)[request.dtc]
        if (fault == null) {
            nrc(NrcError.RequestOutOfRange)
        } else if (ecu.name == "FSNR2000") {
            ack(fault.id.to24BitByteArray() + fault.status.asByteArray + groupedSnapshotData(request.recordNumber))
        } else {
            val response =
                ReadDtcDTCWithSnapshotRecordByDTCNbrResponse(
                    dtc = fault.id,
                    status = fault.status,
                    parameters = fault.snapshots,
                )
            ack(response.asByteArray)
        }
    }

    request("19 18 []", "User_Fault_Memory_ReportDTCSnapshotRecordByDTCNbr") {
        val request = UserFaultMemReportDTCSnapshotRecordByDTCNbrRequest.parse(messagePayload())

        val fault = ecu.dtcFaults(FaultMemory.UserMem)[request.dtc]
        if (fault == null) {
            nrc(NrcError.RequestOutOfRange)
        } else if (ecu.name == "FSNR2000") {
            ack(
                byteArrayOf(request.memorySelection) + fault.id.to24BitByteArray() +
                    fault.status.asByteArray + groupedSnapshotData(request.recordNumber),
            )
        } else {
            val response =
                UserFaultMemReportDTCSnapshotRecordByDTCNbrResponse(
                    memorySelection = request.memorySelection,
                    dtc = fault.id,
                    status = fault.status,
                    parameters = fault.snapshots,
                )
            ack(response.asByteArray)
        }
    }

    request("19 06 []", "ReadDTCInformation_ReportDTCExtendedDataByDTCNbr") {
        val request = ReadDtcReportDTCExtendedDataByDTCNbrRequest.parse(messagePayload())
        val fault = ecu.dtcFaults(FaultMemory.Standard)[request.dtc]
        if (fault == null) {
            nrc(NrcError.RequestOutOfRange)
        } else {
            val response =
                ReadDtcReportDTCExtendedDataByDTCNbrResponse(
                    dtc = fault.id,
                    statusMask = fault.status,
                    extendedDataRecords =
                        fault.extendedData.map {
                            ExtendedDataRecord(
                                recordNumber = it.recordNumber,
                                recordData = it,
                            )
                        },
                )
            ack(response.asByteArray)
        }
    }

    request("19 19 []", "User_Fault_Memory_ReportDTCExtendedDataByDTCNbr") {
        val request = UserFaultMemReportDTCExtendedDataByDTCNbrRequest.parse(messagePayload())
        val fault = ecu.dtcFaults(FaultMemory.UserMem)[request.dtc]
        if (fault == null) {
            nrc(NrcError.RequestOutOfRange)
        } else {
            val response =
                UserFaultMemReportDTCExtendedDataByDTCNbrResponse(
                    memorySelection = request.memorySelection,
                    dtc = fault.id,
                    statusMask = fault.status,
                    extendedDataRecords =
                        fault.extendedData.map {
                            ExtendedDataRecord(
                                recordNumber = it.recordNumber,
                                recordData = it,
                            )
                        },
                )
            ack(response.asByteArray)
        }
    }

    request("31 01 42 00", "Clear_Diagnostic_User_Memory") {
        val userMemFaults = ecu.dtcFaults(FaultMemory.UserMem)
        userMemFaults.clear()
        ecu.logger.info("Cleared all User Memory DTCs via Clear_Diagnostic_User_Memory routine")
        ack()
    }
}

class ReadDtcDTCByStatusMaskResponse(
    val availabilityStatusMask: DTCStatusMask,
    val records: List<DTCAndStatusRecord> = emptyList(),
) {
    val asByteArray: ByteArray
        get() {
            return availabilityStatusMask.asByteArray + records.map { it.asByteArray }.concat()
        }
}

class UserFaultMemReportDTCByStatusMaskRequest(
    val statusMask: DTCStatusMask,
    val memorySelection: Byte,
) {
    companion object {
        fun parse(buffer: ByteBuffer): UserFaultMemReportDTCByStatusMaskRequest {
            val statusMask = DTCStatusMask.parse(buffer)
            val memorySelection = buffer.get()
            // TBD - CDA sends 0x00 for memory selection, but this is not a valid value for user memory selection. (https://github.com/eclipse-opensovd/classic-diagnostic-adapter/issues/599)
            // The ECU simulator will accept it, but the CDA should be fixed to send based on the fault memory selection in the request.
            // if (memorySelection == 0x00.toByte()) { // 0x00 is not a valid user memory selection, it is reserved for standard memory selection
            //     throw IllegalArgumentException("Invalid memory selection: ${memorySelection.toString(16)}")
            // }
            return UserFaultMemReportDTCByStatusMaskRequest(
                statusMask = statusMask,
                memorySelection = memorySelection,
            )
        }
    }
}

class UserFaultMemReportDTCByStatusMaskResponse(
    val memorySelection: Byte,
    val availabilityStatusMask: DTCStatusMask,
    val records: List<DTCAndStatusRecord> = emptyList(),
) {
    val asByteArray: ByteArray
        get() {
            return byteArrayOf(memorySelection) +
                availabilityStatusMask.asByteArray +
                records.map { it.asByteArray }.concat()
        }
}

class ReadDtcNumberOfDTCByStatusMaskResponse(
    val availabilityStatusMask: DTCStatusMask,
    val dtcFormatIdentifier: DTCFormatIdentifier = DTCFormatIdentifier.Iso14229_1,
    val dtcCount: UShort = 0u,
) {
    val asByteArray: ByteArray
        get() {
            return availabilityStatusMask.asByteArray + byteArrayOf(dtcFormatIdentifier.data) + dtcCount.toByteArray()
        }
}

class ReadDtcDTCWithSnapshotRecordByDTCNbrRequest(
    val dtc: Int, // 24 bit
    val recordNumber: Byte,
) {
    companion object {
        fun parse(buffer: ByteBuffer): ReadDtcDTCWithSnapshotRecordByDTCNbrRequest {
            val dtc = buffer.get24BitInt()
            val recordNumber = buffer.get()
            return ReadDtcDTCWithSnapshotRecordByDTCNbrRequest(
                dtc = dtc,
                recordNumber = recordNumber,
            )
        }
    }
}

class ReadDtcDTCWithSnapshotRecordByDTCNbrResponse(
    val dtc: Int, // 24 bit
    val status: DTCStatusMask,
    val parameters: List<DTCSnapshotParameter>,
) {
    val asByteArray: ByteArray
        get() {
            return dtc.to24BitByteArray() + status.asByteArray + parameters.map { it.asByteArray }.concat()
        }
}

class ReadDtcReportDTCExtendedDataByDTCNbrRequest(
    val dtc: Int, // 24 bit
    val recordNumber: Byte,
) {
    companion object {
        fun parse(buffer: ByteBuffer): ReadDtcReportDTCExtendedDataByDTCNbrRequest {
            val dtc = buffer.get24BitInt()
            val recordNumber = buffer.get()
            return ReadDtcReportDTCExtendedDataByDTCNbrRequest(
                dtc = dtc,
                recordNumber = recordNumber,
            )
        }
    }
}

class ReadDtcReportDTCExtendedDataByDTCNbrResponse(
    val dtc: Int,
    val statusMask: DTCStatusMask,
    val extendedDataRecords: List<ExtendedDataRecord> = emptyList(),
) {
    val asByteArray: ByteArray
        get() {
            return dtc.to24BitByteArray() + statusMask.asByteArray + extendedDataRecords.map { it.asByteArray }.concat()
        }
}

class UserFaultMemReportDTCSnapshotRecordByDTCNbrRequest(
    val dtc: Int, // 24 bit
    val recordNumber: Byte, // 0x10 = First occurrence; 0x20 = Last occurrence; 0xff = all snapshot records
    val memorySelection: Byte,
) {
    companion object {
        fun parse(buffer: ByteBuffer): UserFaultMemReportDTCSnapshotRecordByDTCNbrRequest {
            val dtc = buffer.get24BitInt()
            val recordNumber = buffer.get()
            val memorySelection = buffer.get()
            // TBD - CDA sends 0x00 for memory selection, but this is not a valid value for user memory selection. (https://github.com/eclipse-opensovd/classic-diagnostic-adapter/issues/599)
            // The ECU simulator will accept it, but the CDA should be fixed to send based on the fault memory selection in the request.
            // if (memorySelection == 0x00.toByte()) { // 0x00 is not a valid user memory selection, it is reserved for standard memory selection
            //     throw IllegalArgumentException("Invalid memory selection: ${memorySelection.toString(16)}")
            // }
            return UserFaultMemReportDTCSnapshotRecordByDTCNbrRequest(
                dtc = dtc,
                recordNumber = recordNumber,
                memorySelection = memorySelection,
            )
        }
    }
}

class UserFaultMemReportDTCSnapshotRecordByDTCNbrResponse(
    val memorySelection: Byte,
    val dtc: Int, // 24 bit
    val status: DTCStatusMask,
    val parameters: List<DTCSnapshotParameter>,
) {
    val asByteArray: ByteArray
        get() {
            return byteArrayOf(memorySelection) + dtc.to24BitByteArray() + status.asByteArray +
                parameters.map { it.asByteArray }.concat()
        }
}

class UserFaultMemReportDTCExtendedDataByDTCNbrRequest(
    val dtc: Int, // 24 bit
    val recordNumber: Byte = 0x01, // 0x01 = Standard Environment, 0xFF = All
    val memorySelection: Byte,
) {
    companion object {
        fun parse(buffer: ByteBuffer): UserFaultMemReportDTCExtendedDataByDTCNbrRequest {
            val dtc = buffer.get24BitInt()
            val recordNumber = buffer.get()
            val memorySelection = buffer.get()
            // TBD - CDA sends 0x00 for memory selection, but this is not a valid value for user memory selection. (https://github.com/eclipse-opensovd/classic-diagnostic-adapter/issues/599)
            // The ECU simulator will accept it, but the CDA should be fixed to send based on the fault memory selection in the request.
            // if (memorySelection == 0x00.toByte()) { // 0x00 is not a valid user memory selection, it is reserved for standard memory selection
            //     throw IllegalArgumentException("Invalid memory selection: ${memorySelection.toString(16)}")
            // }
            return UserFaultMemReportDTCExtendedDataByDTCNbrRequest(
                dtc = dtc,
                recordNumber = recordNumber,
                memorySelection = memorySelection,
            )
        }
    }
}

class UserFaultMemReportDTCExtendedDataByDTCNbrResponse(
    val memorySelection: Byte,
    val dtc: Int,
    val statusMask: DTCStatusMask,
    val extendedDataRecords: List<ExtendedDataRecord> = emptyList(),
) {
    val asByteArray: ByteArray
        get() {
            return byteArrayOf(memorySelection) + dtc.to24BitByteArray() + statusMask.asByteArray +
                extendedDataRecords.map { it.asByteArray }.concat()
        }
}

private fun groupedSnapshotData(recordNumber: Byte): ByteArray {
    val records =
        listOf(
            byteArrayOf(0x01, 0x02, 0xF1.toByte(), 0x01, 0x0A, 0x14, 0x1E, 0xF1.toByte(), 0x02, 0x28),
            byteArrayOf(0x02, 0x02, 0xF1.toByte(), 0x01, 0x0B, 0x15, 0x1F, 0xF1.toByte(), 0x02, 0x29),
        )
    return records.filter { recordNumber == 0xFF.toByte() || it.first() == recordNumber }.concat()
}
