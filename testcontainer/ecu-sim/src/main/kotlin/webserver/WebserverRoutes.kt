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

@file:OptIn(ExperimentalUuidApi::class)

package webserver

import SimEcu
import ecu.FaultMemory
import ecu.dataTransfersDownload
import ecu.dtcFaults
import ecu.ecuState
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.NotFoundException
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.put
import kotlinx.serialization.Serializable
import library.decodeHex
import library.toHexString
import networkInstances
import org.slf4j.MDC
import utils.dtcToId
import utils.toUuid
import kotlin.uuid.ExperimentalUuidApi

fun findByEcuName(ecuName: String): SimEcu? {
    networkInstances().forEach { network ->
        val ecu = network.findEcuByName(ecuName, true)
        if (ecu != null) {
            return ecu
        }
    }
    val canEcu = can.CanNetworks.findEcuByName(ecuName, true)
    if (canEcu != null) {
        return canEcu
    }
    throw NotFoundException()
}

fun findByEcuName(call: ApplicationCall): SimEcu? {
    val ecuName = call.parameters["ecu"].orEmpty()
    return findByEcuName(ecuName)
}

fun Route.addStateRoutes() {
    post("/reset") {
        MDC.clear()
        networkInstances().forEach { network ->
            network.reset()
        }
        // The CAN networks share their SimEcu instances with the DoIP entities
        // reset above; the ISO-TP endpoints keep no cross-message state, so this
        // is a no-op kept for symmetry.
        can.CanNetworks.all().forEach { net -> net.reset() }
        call.respond(HttpStatusCode.NoContent)
    }

    get("/{ecu}/state") {
        MDC.clear()
        val ecu = findByEcuName(call.parameters["ecu"]!!) ?: throw NotFoundException()
        call.respond(HttpStatusCode.OK, ecu.ecuState().toDto())
    }

    put("/{ecu}/state") {
        MDC.clear()
        val ecu = findByEcuName(call.parameters["ecu"]!!) ?: throw NotFoundException()
        val updateDto = call.receive<EcuStateDto>()
        val ecuState = ecu.ecuState()
        ecuState.updateWith(updateDto)
        call.respond(HttpStatusCode.OK, ecu.ecuState().toDto())
    }

    put("/{ecu}/state/blocks/{blockId}") {
        MDC.clear()
        val ecu = findByEcuName(call.parameters["ecu"]!!) ?: throw NotFoundException()
        val blockId = call.parameters["blockId"]?.toUuid() ?: throw NotFoundException()
        val updateDto = call.receive<DataBlockDto>()
        val ecuState = ecu.ecuState()
        val block = ecuState.blocks.firstOrNull { block -> block.id == blockId } ?: throw NotFoundException()
        block.updateWith(updateDto)
        call.respond(HttpStatusCode.OK, ecu.ecuState().toDto())
    }
}

fun Route.addFlashTransferRoutes() {
    get("/{ecu}/datatransfers/downloads") {
        MDC.clear()
        val ecu = findByEcuName(call.parameters["ecu"]!!) ?: throw NotFoundException()
        val transfers = ecu.dataTransfersDownload()
        call.respond(HttpStatusCode.OK, mapOf("transfers" to transfers.map { it.toDto() }))
    }
}

fun SimEcu.recordedData() = this.storedProperty { mutableListOf<String>() }

fun Route.addRecordingRoutes() {
    // Starts a new recording, discarding the frames of an earlier one.
    post("/{ecu}/record") {
        val ecu = findByEcuName(call.parameters["ecu"]!!) ?: throw NotFoundException()
        val earlierRecording by ecu.recordedData()
        earlierRecording.clear()
        ecu.addOrReplaceEcuInterceptor("RECORDER", alsoCallWhenEcuIsBusy = true) {
            val recordedData by ecu.recordedData()
            recordedData.add(this.message.toHexString(separator = ""))
            false
        }
        call.respond(HttpStatusCode.NoContent)
    }

    // Stops the recording and returns its frames, which are then discarded.
    delete("/{ecu}/record") {
        val ecu = findByEcuName(call.parameters["ecu"]!!) ?: throw NotFoundException()
        ecu.removeInterceptor("RECORDER")
        val recordedData by ecu.recordedData()
        val frames = recordedData.toList()
        recordedData.clear()
        call.respond(HttpStatusCode.OK, frames)
    }

    get("/{ecu}/record") {
        val ecu = findByEcuName(call.parameters["ecu"]!!) ?: throw NotFoundException()
        val recordedData by ecu.recordedData()
        call.respond(HttpStatusCode.OK, recordedData)
    }
}

fun Route.addDtcFaultsRoutes() {
    get("/{ecu}/dtc") {
        call.respond(mapOf("items" to FaultMemory.entries.map { mapOf("name" to it.name) }))
    }

    get("/{ecu}/dtc/{faultMemory}") {
        val ecu = findByEcuName(call) ?: return@get
        val dtcFaults = ecu.dtcFaultsByApplicationCall(call) ?: return@get
        val response = dtcFaults.values.map { it.toDto() }
        ecu.logger.info("Retrieving DTCs from ${call.parameters["faultMemory"].orEmpty()}")
        call.respond(response)
    }

    put("/{ecu}/dtc/{faultMemory}") {
        val ecu = findByEcuName(call) ?: return@put
        val dtcFaults = ecu.dtcFaultsByApplicationCall(call) ?: return@put
        val dto = call.receive<DtcFaultDto>()
        val dtcFault = dtcFaultFromDto(dto)
        dtcFaults[dtcFault.id] = dtcFault
        ecu.logger.info(
            "Adding DTC ${dtcFault.id.toString(
                16,
            )} with status ${dtcFault.status.asByte.toString(16)} to ${call.parameters["faultMemory"].orEmpty()}",
        )
        call.respond(HttpStatusCode.Created, mapOf("message" to "DTC was created"))
    }

    delete("/{ecu}/dtc/{faultMemory}/{faultId}") {
        val ecu = findByEcuName(call) ?: return@delete
        val faultId = call.parameters["faultId"]!!.dtcToId()
        val dtcFaults = ecu.dtcFaultsByApplicationCall(call) ?: return@delete
        ecu.logger.info("Removing DTC $faultId} from ${call.parameters["faultMemory"].orEmpty()}")
        dtcFaults.remove(faultId)
        call.respond(HttpStatusCode.OK, mapOf("message" to "DTCs were deleted"))
    }

    delete("/{ecu}/dtc/{faultMemory}") {
        val ecu = findByEcuName(call) ?: return@delete
        val dtcFaults = ecu.dtcFaultsByApplicationCall(call) ?: return@delete
        dtcFaults.clear()
        ecu.logger.info("Removing all DTCs from ${call.parameters["faultMemory"].orEmpty()}")
        call.respond(HttpStatusCode.OK, mapOf("message" to "DTCs were deleted"))
    }
}

private suspend fun SimEcu.dtcFaultsByApplicationCall(call: ApplicationCall) =
    try {
        this.dtcFaults(FaultMemory.byName(call.parameters["faultMemory"].orEmpty()))
    } catch (_: Exception) {
        call.respond(
            HttpStatusCode.BadRequest,
            mapOf("message" to "Fault memory ${call.parameters["faultMemory"].orEmpty()} doesn't exist"),
        )
        null
    }

/**
 * DTO for configuring an inbound interceptor.
 * [request] is a hex pattern for matching incoming UDS requests (supports `[]` as wildcard for `.*`).
 * [response] is the hex response to send back (empty string = suppress response / simulate ECU offline).
 *   `null` = forward the request to the regular ECU handler (useful together with timing options).
 * [removeAfterNRequest] optionally auto-removes the interceptor after N matched requests.
 *
 * Timing options (all optional, applied in this order before the final response):
 * [delayMs] waits before the first response (pending NRC or final response) is sent.
 * [pendingResponses] sends `7F <SID> 78` (response pending) this many times.
 * [pendingIntervalMs] gap after each response pending NRC (default 1000 ms).
 *
 * While delaying, the ECU is busy, so concurrent requests are answered with NRC 0x21.
 */
@Serializable
data class SimpleInterceptorDto(
    val request: String,
    val response: String? = "",
    val removeAfterNRequest: Int? = null,
    val delayMs: Long? = null,
    val pendingResponses: Int? = null,
    val pendingIntervalMs: Long? = null,
    val precedingResponses: List<String>? = null,
    val precedingIntervalMs: Long? = null,
)

private const val NRC_RESPONSE_PENDING: Byte = 0x78
private const val DEFAULT_PENDING_INTERVAL_MS = 1000L

/**
 * Routes to simulate DoIP TCP connection disruptions.
 *
 * - POST /disconnect: Closes all active TCP connections on all DoIP entities.
 *   This simulates a network disconnect or ECU reboot where the TCP link is lost.
 *   After the disconnect, ECUs will re-announce themselves via VAMs and the tester
 *   should re-establish the connection.
 */
fun Route.addDisconnectRoutes() {
    post("/disconnect") {
        MDC.clear()
        var closedConnections = 0

        networkInstances().forEach { network ->
            network.doipEntities.forEach { entity ->
                entity.connectionHandlers.toList().forEach { handler ->
                    handler.closeSocket()
                    closedConnections++
                }
            }
        }

        call.respond(
            HttpStatusCode.OK,
            mapOf("message" to "Closed $closedConnections TCP connection(s)"),
        )
    }
}

/**
 * Routes to install/remove named inbound interceptors on ECUs.
 * This is used in integration tests to simulate custom ECU responses
 * (e.g., malformed responses, suppressed responses, or temporary overrides).
 *
 * - PUT /interceptor/{ecu}/inbound/{interceptorName}: Install or replace a named interceptor
 * - DELETE /interceptor/{ecu}/inbound/{interceptorName}: Remove a named interceptor
 */
fun Route.addInterceptorRoutes() {
    put("/interceptor/{ecu}/inbound/{interceptorName}") {
        val ecu = findByEcuName(call) ?: return@put
        val interceptorName = call.parameters["interceptorName"].orEmpty()
        if (interceptorName.isBlank()) {
            call.respond(HttpStatusCode.BadRequest, "interceptorName must not be blank")
            return@put
        }
        val dto = call.receive<SimpleInterceptorDto>()
        val regex =
            Regex(
                dto.request
                    .uppercase()
                    .replace(" ", "")
                    .replace("[]", ".*"),
            )
        val removeAfterNRequest = dto.removeAfterNRequest
        var matchCount = 0

        ecu.addOrReplaceEcuInterceptor(interceptorName, alsoCallWhenEcuIsBusy = false) {
            val incomingHex = this.message.toHexString(separator = "").uppercase()
            if (incomingHex.matches(regex)) {
                matchCount += 1
                dto.delayMs?.takeIf { it > 0 }?.let { Thread.sleep(it) }
                val pendingCount = dto.pendingResponses ?: 0
                if (pendingCount > 0) {
                    val pending = byteArrayOf(0x7F, this.message[0], NRC_RESPONSE_PENDING)
                    val interval = dto.pendingIntervalMs ?: DEFAULT_PENDING_INTERVAL_MS
                    repeat(pendingCount) {
                        request.respond(pending)
                        Thread.sleep(interval)
                    }
                }
                dto.precedingResponses?.forEach { preceding ->
                    Thread.sleep(dto.precedingIntervalMs ?: DEFAULT_PENDING_INTERVAL_MS)
                    request.respond(preceding.replace(" ", "").decodeHex())
                }
                val response = dto.response
                if (response == null) {
                    // forward to the regular ECU request handlers
                    continueMatching()
                } else if (response.isNotBlank()) {
                    respond(response.replace(" ", "").decodeHex())
                }
                // If response is blank, suppress response (ECU offline simulation)
                if (removeAfterNRequest != null && matchCount >= removeAfterNRequest) {
                    ecu.removeInterceptor(interceptorName)
                }
                true
            } else {
                false
            }
        }
        call.respond(HttpStatusCode.Accepted)
    }

    delete("/interceptor/{ecu}/inbound/{interceptorName}") {
        val ecu = findByEcuName(call) ?: return@delete
        val interceptorName = call.parameters["interceptorName"].orEmpty()
        if (interceptorName.isBlank()) {
            call.respond(HttpStatusCode.BadRequest, "interceptorName must not be blank")
            return@delete
        }
        ecu.removeInterceptor(interceptorName)
        call.respond(HttpStatusCode.NoContent)
    }
}
