.. SPDX-FileCopyrightText: 2026 Copyright (c) Contributors to the Eclipse Foundation
..
.. See the NOTICE file(s) distributed with this work for additional
.. information regarding copyright ownership.
..
.. This program and the accompanying materials are made available under the
.. terms of the Apache License Version 2.0 which is available at
.. https://www.apache.org/licenses/LICENSE-2.0
..
.. SPDX-License-Identifier: Apache-2.0

.. _architecture_uds_communication:

UDS Communication
-----------------

The UDS (Unified Diagnostic Services) application layer sits above the transport
layer and implements the request-response protocol defined in ISO 14229. It handles
service payload construction, response matching, negative response code processing,
tester present session keepalive, and functional group communication.

Communication parameters control timing, retry behavior, and tester present generation.
These are sourced from the diagnostic database (MDD files) and may vary per logical link.


Communication Parameters
^^^^^^^^^^^^^^^^^^^^^^^^^

.. arch:: UDS Communication Parameters
    :id: arch~uds-communication-parameters
    :status: draft

    The UDS application layer is parameterized through a set of communication parameters
    (COM parameters) that control response timeouts, NRC handling policies, and tester
    present behavior. These parameters are sourced from the diagnostic database (MDD files)
    and can vary per logical link.

    **Response Timing Parameters**

    .. list-table::
       :header-rows: 1
       :widths: 25 40 15 20

       * - Name
         - Function
         - Default value
         - Comment
       * - CP_P6Max
         - Timeout after sending a successful request, for the complete reception of the response message (in uS)
         - 1000000
         - In case of a timeout, CP_RepeatReqCountApp has to be used to retry until exhausted, or a completion timeout is reached
       * - CP_P6Star
         - Enhanced timeout after receiving a NRC 0x78 to wait for the complete reception of the response message (in uS)
         - 1000000
         -
       * - CP_RepeatReqCountApp
         - Repetition of last request in case of timeout, transmission or receive error
         - 2
         - Only applies to application layer messages

    **Request Serialization Parameters**

    .. list-table::
       :header-rows: 1
       :widths: 25 40 15 20

       * - Name
         - Function
         - Default value
         - Comment
       * - CP_RequestPermitTimeout
         - Maximum time a request waits for the per-ECU semaphore before it fails with a
           timeout error (in uS)
         - Holder deadline
         - CDA specific, not part of ISO 14229-5. Can be set in the diagnostic database or
           in the CDA configuration; precedence follows the regular com param handling.
           When set, it replaces the holder deadline, see :need:`arch~uds-request-response`.

    In addition, the CDA configuration provides a maximum total wait for the permit and a
    grace margin added to the holder deadline.


    **NRC Handling Parameters**

    .. list-table::
       :header-rows: 1
       :widths: 25 40 15 20

       * - Name
         - Function
         - Default value
         - Comment
       * - CP_RC21Handling
         - Repetition mode in case of NRC 21
         - Continue until RC21 timeout
         - | 0 = Disabled
           | 1 = Continue handling negative responses until CP_RC21CompletionTimeout
           | 2 = Continue handling unlimited
       * - CP_RC21CompletionTimeout
         - Time period the tester accepts for repeated NRC 0x21 and retries, while waiting for a positive response in uS
         - 25000000
         -
       * - CP_RC21RequestTime
         - Time between a NRC 0x21 and the retransmission of the same request (in uS)
         - 200000
         -
       * - CP_RC78Handling
         - Repetition mode in case of NRC 78
         - Continue until RC78 timeout
         - | 0 = Disabled
           | 1 = Continue handling negative responses until CP_RC78CompletionTimeout
           | 2 = Continue handling unlimited
       * - CP_RC78CompletionTimeout
         - Time period the tester accepts for repeated NRC 0x78, and waits for a positive response (in uS)
         - 25000000
         -
       * - CP_RC94Handling
         - Repetition mode in case of NRC 94
         - Continue until RC94 timeout
         - | 0 = Disabled
           | 1 = Continue handling negative responses until CP_RC94CompletionTimeout
           | 2 = Continue handling unlimited
       * - CP_RC94CompletionTimeout
         - Time period the tester accepts for repeated NRC 0x94, and waits for a positive response (in uS)
         - 25000000
         -
       * - CP_RC94RequestTime
         - Time between a NRC 0x94 and the retransmission of the same request (in uS)
         - 200000
         -

    **Tester Present Parameters**

    .. list-table::
       :header-rows: 1
       :widths: 25 40 15 20

       * - Name
         - Function
         - Default value
         - Comment
       * - CP_TesterPresentHandling
         - Define Tester Present generation
         - Enabled
         - | 0 = Do not generate
           | 1 = Generate Tester Present Messages
       * - CP_TesterPresentAddrMode
         - Addressing mode for sending Tester Present
         - Physical
         - | 0 = Physical
           | 1 = Functional, not relevant in CDA case
       * - CP_TesterPresentReqResp
         - Define expectation for Tester Present responses
         - Response expected
         - | 0 = No response expected
           | 1 = Response expected
       * - CP_TesterPresentSendType
         - Define condition for sending tester present
         - On idle
         - | 0 = Fixed periodic
           | 1 = When bus has been idle (Interval defined by CP_TesterPresentTime)
       * - CP_TesterPresentMessage
         - Message to be sent for tester present
         - 3E00
         -
       * - CP_TesterPresentExpPosResp
         - Expected positive response (if required)
         - 7E00
         -
       * - CP_TesterPresentExpNegResp
         - Expected negative response (if required)
         - 7F3E
         - A tester present error should be reported in the log, tester present sending should be continued
       * - CP_TesterPresentTime
         - Timing interval for tester present messages in uS
         - 2000000
         -

    .. note::

       When these parameters are sourced from MDD files, multiple files could define
       different values for the same logical address due to duplicated logical addresses.


Request-Response Flow
^^^^^^^^^^^^^^^^^^^^^^

.. arch:: UDS Request-Response Flow
    :id: arch~uds-request-response
    :links: testset~uds-request-permit-timeout
    :status: draft

    The UDS application layer implements the request-response flow using per-ECU
    semaphores for serialization, a SID-specific lookup table for response matching,
    and a layered retry strategy split between the UDS and transport layers.

    **Per-ECU Semaphore**

    A semaphore with a permit count of 1 is allocated per ECU logical address. Because
    the key is the logical address, ECUs that share a logical address (e.g., before
    variant detection) implicitly share the same semaphore. The semaphore is acquired
    before the request is sent and held for the entire send-and-receive cycle, including
    any NRC-driven waiting or retransmission. It is released only after the final response
    is received or an error occurs.

    **Permit Acquisition Timeout**

    Waiting for the semaphore is bounded. If the wait ends without a permit, the request
    fails with a timeout error and nothing is transmitted to the ECU. The bound is resolved
    as follows:

    1. **Explicit timeout**: If ``CP_RequestPermitTimeout`` is provided for the target ECU
       by the diagnostic database or the CDA configuration (the regular com param
       precedence, ``ComParamPrecedence``, decides between both), it is used as a fixed
       timeout starting when the request starts waiting. The holder deadline is ignored.
    2. **Holder deadline** (default): Otherwise the request waits until the deadline of the
       request currently holding the semaphore, plus a configurable grace margin.

    **Holder Deadline**

    Each semaphore stores the deadline of its current holder, i.e. the latest point in time
    the in-flight request can still occupy the ECU. The holder computes it from *its own*
    communication parameters (physical or functional link) and request options:

    .. code-block:: text

       on permit acquired:
         deadline = now + (CP_RepeatReqCountApp + 1) * T_response
         T_response = caller supplied response timeout, otherwise CP_P6Max

       on entering NRC handling (first NRC of the kind):
         deadline += CP_RC21CompletionTimeout   (NRC 0x21, handling = until timeout)
         deadline += CP_RC78CompletionTimeout   (NRC 0x78, handling = until timeout)
         deadline += CP_RC94CompletionTimeout   (NRC 0x94, handling = until timeout)
         deadline  = unbounded                  (handling = unlimited)

    The holder deadline is used rather than a value derived from the waiting request,
    because how long the ECU stays occupied depends on the in-flight request: its caller
    supplied timeout, its link (a functional request uses the functional com params and
    waits for multiple ECUs), and, before variant detection, the com params of another ECU
    description sharing the same logical address.

    A waiting request re-evaluates its wait whenever the holder deadline is extended or the
    permit is handed to the next request. If several requests are queued, the wait thus
    follows each holder in turn. The total wait is capped by the configured maximum, which
    also bounds waits behind holders with unlimited NRC handling or a misbehaving holder.

    For requests that need permits of multiple ECUs (e.g. functional group communication),
    the wait is bounded by the latest holder deadline of the involved ECUs. With an explicit
    ``CP_RequestPermitTimeout``, the largest value of the involved ECUs is used.

    .. uml::
        :caption: Permit acquisition with holder deadline

        @startuml
        skinparam backgroundColor #FFFFFF
        participant "Request A\n(holder)" as A
        participant "Per-ECU\nsemaphore" as S
        participant "Request B\n(waiting)" as B
        participant "ECU" as ECU

        A -> S: acquire permit
        S -> S: deadline = now + (RepeatReqCountApp + 1) * T_response
        A -> ECU: request
        B -> S: acquire permit
        note right of B: No CP_RequestPermitTimeout:\nwait until deadline + grace\n(capped by maximum)
        ECU --> A: NRC 0x78
        A -> S: deadline += CP_RC78CompletionTimeout
        S --> B: deadline changed, re-evaluate wait
        ECU --> A: final response
        A -> S: release permit
        S --> B: permit granted
        B -> S: set own deadline
        B -> ECU: request
        @enduml

    .. note::

       No ISO 14229-5 communication parameter describes this waiting time, so a CDA
       specific parameter is used. ``CP_P3Phys`` / ``CP_P3Func`` define a *minimum* delay
       between requests without response, ``CP_P6Max`` / ``CP_P6Star`` bound the wait for a
       response *after* transmission, and the ``CP_RCxxCompletionTimeout`` parameters bound
       the NRC handling of the request that currently holds the ECU. These parameters are
       only used as inputs for the holder deadline.

    **Request Transmission**

    The UDS layer constructs a payload containing the tester source address, target ECU
    address, and UDS request data. This payload is passed to the selected transport for
    transmission. Transport-specific transmission failures are returned to the UDS layer.

    **Response Matching Algorithm**

    Before sending, the UDS layer extracts a prefix of the request payload whose length
    is determined by a SID-to-length lookup table. This prefix is used to match the
    eventual response:

    .. list-table:: Response match length by SID
       :header-rows: 1
       :widths: 10 10 40

       * - SID
         - Length
         - Description
       * - ``0x14``
         - 1
         - ClearDiagnosticInformation (SID only)
       * - ``0x22``
         - 3
         - ReadDataByIdentifier (SID + 2-byte DID)
       * - ``0x2E``
         - 3
         - WriteDataByIdentifier (SID + 2-byte DID)
       * - ``0x31``
         - 4
         - RoutineControl (SID + sub-function + 2-byte RID)
       * - ``0x34``
         - 1
         - RequestDownload (SID only)
       * - ``0x35``
         - 1
         - RequestUpload (SID only)
       * - ``0x36``
         - 2
         - TransferData (SID + blockSequenceCounter, echoed in the positive response)
       * - ``0x37``
         - 1
         - RequestTransferExit (SID only)
       * - default
         - 2
         - SID + sub-function byte (or similar)

    For a positive response, the first byte equals the sent SID plus ``0x40`` (ISO 14229
    positive response bitmask) and the subsequent bytes up to the match length equal the
    corresponding bytes of the original request. If the request payload is shorter than
    the SID-specific match length, the match is performed only up to the available payload
    length. For a negative response, the first byte is ``0x7F`` and the second byte
    equals the sent SID.

    NRC 0x78, 0x21, and 0x94 are classified at the transport boundary by the shared
    ``pending_nrc_from_raw()`` function into typed ``TransportResponse::Pending(PendingNrc)``
    variants (``ResponsePending``, ``BusyRepeatRequest``, ``TemporarilyNotAvailable``).
    This classification runs in both the DoIP transport (``doip_event_to_transport()``,
    ``cda-comm-doip/src/lib.rs``) and the CAN transport (``exchange.read_response()``,
    ``cda-comm-can/src/gateway/mod.rs``), ensuring identical behaviour across all
    transports. These typed variants are then processed by the NRC handling logic
    (see :need:`arch~uds-nrc-handling`) before SID matching is applied to the final
    response. All other NRCs flow through as ``TransportResponse::UdsResponse`` final
    responses without transport-level interception.

    **Timeout and Retry Strategy**

    The caller may optionally override the default response timeout. When NRC 0x78 is
    received, the active timeout switches from ``CP_P6Max`` to ``CP_P6Star``. Application-
    layer retries (``CP_RepeatReqCountApp``) are independent of any transport-level
    retries configured by the selected transport.

    The active timeout is a deadline for the attempt: frames of the ECU that do not
    answer the request (e.g. responses to functional ``TesterPresent`` requests, or late
    responses to earlier requests) are ignored and do not extend it. Only NRC 0x78 sets
    a new deadline, ``CP_P6Star`` after its reception.

    Each application-layer attempt uses a *fresh* response channel. When an attempt
    is retried (transmission error, receive error, or plain timeout with no response),
    the previous attempt's channel is dropped, which signals the gateway's per-request
    task to stop. This ensures a retry is gated solely by that attempt's own timeout: a
    late response or error from a prior, superseded attempt can no longer leak into the
    current attempt and trigger an immediate (sub-timeout) retry.

    Dropping the previous attempt's channel only *signals* its gateway task to stop; it
    does not by itself guarantee that task has finished releasing whatever per-ECU
    resource it holds (e.g. a DoIP connection mutex, or - for CAN, which has no
    equivalent per-connection lock - an ISO-TP socket bound to the same CAN ID pair).
    To close that gap, ``EcuGateway::send`` returns a handle to its per-request task,
    and the UDS layer awaits the *previous* attempt's handle - bounded by a short,
    fixed grace period (``RETRY_TEARDOWN_GRACE``, 500 ms) - before issuing the next
    attempt. If a gateway task does not finish within the grace period, a warning is
    logged and the next attempt proceeds anyway, so a misbehaving gateway task cannot
    stall retries indefinitely.

    .. uml::
        :caption: UDS Request-Response Flow

        @startuml
        skinparam backgroundColor #FFFFFF
        skinparam sequenceArrowThickness 2

        participant "Caller" as Caller
        participant "CDA\n(UDS Layer)" as UDS
        participant "Transport\n(DoIP or CAN)" as Transport
        participant "ECU" as ECU

        == Request ==
        Caller -> UDS: UDS request (service, payload)
        activate UDS

        UDS -> UDS: Acquire per-ECU\nsemaphore (by logical addr)
        note right: Timeout: CP_RequestPermitTimeout\n(or holder deadline)

        UDS -> UDS: Extract request prefix\nfor response matching\n(length varies by SID)

        UDS -> Transport: ServicePayload\n[tester_addr, ecu_addr, data]
        Transport -> ECU: Transport request

        == Response Matching ==
        ECU --> Transport: UDS response
        Transport --> UDS: TransportResponse

        alt Positive response (SID + 0x40 + echoed prefix)
            UDS -> UDS: Prefix match confirmed
            UDS --> Caller: Response data
        else Negative response (0x7F + SID)
            UDS -> UDS: SID match confirmed
            UDS --> Caller: Negative response
        else Unmatched response
            UDS -> UDS: Log warning, discard
            UDS -> UDS: Continue waiting\nfor matching response
        end

        UDS -> UDS: Release per-ECU\nsemaphore
        deactivate UDS
        @enduml


NRC Handling
^^^^^^^^^^^^

.. arch:: UDS NRC Handling
    :id: arch~uds-nrc-handling
    :status: draft

    The UDS application layer implements a dual-loop architecture for handling Negative
    Response Codes (NRCs). The outer loop handles retransmission (for NRC 0x21 and 0x94),
    while the inner loop handles continued waiting (for NRC 0x78). Each NRC type has an
    independent handling policy and timing configuration.

    **Dual-Loop Architecture**

    - **Outer loop** (``'send``): Transmits the UDS request to the selected transport. On NRC 0x21
      (Busy, Repeat Request) or NRC 0x94 (Temporarily Not Available), control returns to
      this loop after a configured delay, causing the request to be retransmitted.
    - **Inner loop** (``'read_uds_messages``): Waits for responses from the selected transport. On
      NRC 0x78 (Response Pending), the timeout is extended and the loop continues waiting
      without retransmission.

    **NRC 0x78 -- Response Pending**

    When the ECU signals NRC 0x78, it has accepted the request but needs more time. The
    CDA switches to the enhanced timeout ``CP_P6Star`` and continues waiting in the inner
    loop. The handling policy ``CP_RC78Handling`` determines behavior:

    - **Disabled (0)**: Do not handle; report as negative response.
    - **Continue until timeout (1)**: Keep waiting until ``CP_RC78CompletionTimeout``.
    - **Continue unlimited (2)**: Keep waiting indefinitely.

    **NRC 0x21 -- Busy, Repeat Request**

    When the ECU signals NRC 0x21, it is temporarily busy. The CDA waits for
    ``CP_RC21RequestTime`` and then retransmits the original request by breaking back to
    the outer loop. The handling policy ``CP_RC21Handling`` determines behavior:

    - **Disabled (0)**: Do not handle; report as negative response.
    - **Continue until timeout (1)**: Retry until ``CP_RC21CompletionTimeout``.
    - **Continue unlimited (2)**: Retry indefinitely.

    **NRC 0x94 -- Temporarily Not Available**

    When the ECU signals NRC 0x94, the requested resource is temporarily unavailable. The
    CDA waits for ``CP_RC94RequestTime`` and then retransmits the original request. The
    handling policy ``CP_RC94Handling`` determines behavior:

    - **Disabled (0)**: Do not handle; report as negative response.
    - **Continue until timeout (1)**: Retry until ``CP_RC94CompletionTimeout``.
    - **Continue unlimited (2)**: Retry indefinitely.

    **NRC Classification**

    NRC 0x78, 0x21, and 0x94 are classified at the transport boundary by the shared
    ``pending_nrc_from_raw()`` function. Both CAN and DoIP transports call this function
    before forwarding a response, classifying the three pending-lifecycle codes into typed
    ``TransportResponse::Pending(PendingNrc)`` variants
    (``ResponsePending``, ``BusyRepeatRequest``, ``TemporarilyNotAvailable``). This
    guarantees identical classification behaviour regardless of the underlying transport.
    All other NRCs are delivered as ``TransportResponse::UdsResponse(ServicePayload)``
    for standard SID-based matching at the UDS service layer.

    .. uml::
        :caption: NRC Data Flow -- End-to-End Classification Pipeline

        @startuml
        skinparam backgroundColor #FFFFFF
        skinparam componentStyle rectangle

        title "UDS NRC Classification Pipeline"

        package "Transport Layer" {
          [DoIP TCP Reader\n(try_read)] as DoipRead
          [CAN ISO-TP Reader\n(exchange.read_response)] as CanRead
        }

        package "Receiver / Per-ECU Routing" {
          [DoIP connection_receiver\nBypass TesterPresent NRCs\nRoute by source_address] as DoipRecv
          [CAN Gateway\nExtend ISO-TP deadline\non pending NRC] as CanGw
        }

        package "Shared UDS Boundary\ncda-interfaces/src/uds.rs" {
          (pending_nrc_from_raw) as PendingCheck
          (uds_response_from_raw) as FinalWrap
        }

        package "TransportResponse\necugateway.rs" {
          [TransportResponse::Pending\n{PendingNrc}] as PendingResp
          [TransportResponse::UdsResponse\n{ServicePayload}] as FinalResp
        }

        package "UDS Transport Layer\ncda-comm-uds/src/transport.rs" {
          [send_with_raw_payload\n'read_uds_messages loop] as UdsTransport
        }

        package "UDS Service Layer\ncda-core" {
          [convert_from_uds()\nMap raw bytes to\nDiagServiceResponse] as Convert
          [as_nrc()\nExtract NRC code +\ndescription + SID] as AsNrc
          [extract_nrc_from_raw_data()\nFallback for unmapped\nnegative responses] as ExtractNrc
        }

        DoipRead --> DoipRecv : DiagnosticResponse::Msg
        CanRead --> CanGw : Raw UDS bytes

        DoipRecv --> PendingCheck : data, source_address
        CanGw --> PendingCheck : data, source_address

        PendingCheck --> PendingResp : [YES] 0x78 / 0x21 / 0x94
        PendingCheck --> FinalWrap : [NO]

        FinalWrap --> FinalResp : ServicePayload

        PendingResp --> UdsTransport : Retry or extend wait

        FinalResp --> UdsTransport : Final response

        UdsTransport --> Convert : Ok(ServicePayload)
        Convert --> AsNrc : DiagServiceResponse.as_nrc()
        Convert --> ExtractNrc : Fallback when\nno mapped response data

        note bottom of DoipRecv
            TesterPresent NRCs (7F 3E xx)
            are intercepted in connections.rs
            before any per-ECU routing.
        end note

        note bottom of CanGw
            CAN extends the ISO-TP
            socket deadline when a
            pending NRC arrives, then
            forwards to the same
            classification function.
        end note

        note bottom of PendingResp
            0x78 ResponsePending:
              extend timeout (CP_P6Star)
              keep waiting in inner loop
            0x21 BusyRepeatRequest:
              sleep CP_RC21RequestTime
              retransmit via outer loop
            0x94 TemporarilyNotAvailable:
              sleep CP_RC94RequestTime
              retransmit via outer loop
        end note

        note bottom of FinalResp
            Carries all non-pending responses:
            - Positive responses (SID | 0x40)
            - Non-pending NRCs (0x22, 0x31, 0x33, ...)
        end note
        @enduml

    **Policy Validation**

    Before acting on any NRC, the CDA validates the handling policy and checks the elapsed
    time against the configured completion timeout. If the policy is disabled or the timeout
    has been exceeded, the NRC is reported to the caller as a terminal negative response.

    .. uml::
        :caption: UDS NRC Handling -- Dual-Loop Architecture

        @startuml
        skinparam backgroundColor #FFFFFF
        skinparam sequenceArrowThickness 2

        participant "CDA\n(UDS Layer)" as UDS
        participant "Transport\n(DoIP or CAN)" as Transport
        participant "ECU" as ECU

        == Outer Loop ('send): Transmit Request ==
        UDS -> Transport: UDS request
        Transport -> ECU: Transport request

        == Inner Loop ('read_uds_messages): Await Response ==

        alt NRC 0x78 (Response Pending)
            ECU --> Transport: NRC 0x78
            Transport --> UDS: ResponsePending
            note right of UDS: Switch timeout to CP_P6Star\nValidate CP_RC78Handling policy\nStay in inner loop (no retransmit)
            ECU --> Transport: Final response
            Transport --> UDS: UDS response

        else NRC 0x21 (Busy, Repeat Request)
            ECU --> Transport: NRC 0x21
            Transport --> UDS: BusyRepeatRequest
            note right of UDS: Validate CP_RC21Handling policy\nWait CP_RC21RequestTime
            UDS -> UDS: Break to outer loop\n(retransmit request)
            UDS -> Transport: UDS request (retransmit)
            Transport -> ECU: Transport request
            ECU --> Transport: Final response
            Transport --> UDS: UDS response

        else NRC 0x94 (Temporarily Not Available)
            ECU --> Transport: NRC 0x94
            Transport --> UDS: TemporarilyNotAvailable
            note right of UDS: Validate CP_RC94Handling policy\nWait CP_RC94RequestTime
            UDS -> UDS: Break to outer loop\n(retransmit request)
            UDS -> Transport: UDS request (retransmit)
            Transport -> ECU: Transport request
            ECU --> Transport: Final response
            Transport --> UDS: UDS response

        else Direct Response
            ECU --> Transport: UDS response
            Transport --> UDS: UDS response
            note right of UDS: Within CP_P6Max
        end
        @enduml

    The following diagram shows the complete lifecycle of a UDS response byte
    from the ECU, through the transport classification, through the UDS retry
    logic, and finally to the service-layer NRC interpretation:

    .. uml::
        :caption: Complete NRC Response Lifecycle

        @startuml
        skinparam backgroundColor #FFFFFF
        skinparam sequenceArrowThickness 2

        participant "ECU" as ECU
        participant "Transport\n(DoIP / CAN)" as Transport
        participant "Classification\npending_nrc_from_raw()" as Classify
        participant "UDS Transport\nsend_with_raw_payload()" as UdsTx
        participant "UDS Service\nconvert_from_uds()" as UdsSvc

        == ECU sends raw UDS response ==
        ECU -> Transport: Raw bytes\n[0x7F, SID, NRC]

        == Transport classification ==
        Transport -> Classify: data, source_address

        alt Pending NRC (0x78 / 0x21 / 0x94)
            Classify -> Transport: TransportResponse::Pending(PendingNrc)
            Transport -> UdsTx: PendingNrc

            group Dual-Loop NRC Handling
                alt 0x78 (ResponsePending)
                    UdsTx -> UdsTx: Switch timeout to CP_P6Star
                    note right: Stay in inner loop,\nwait for final response
                    UdsTx -> Transport: Continue reading
                    Transport -> ECU: (no retransmit)
                    ECU -> Transport: Final response
                    Transport -> UdsTx: TransportResponse::UdsResponse

                else 0x21 (BusyRepeatRequest)
                    UdsTx -> UdsTx: Validate CP_RC21Handling
                    note right: Sleep CP_RC21RequestTime,\nthen retransmit
                    UdsTx -> Transport: Retransmit request
                    Transport -> ECU: Diagnostic Message
                    ECU -> Transport: Final response
                    Transport -> UdsTx: TransportResponse::UdsResponse

                else 0x94 (TemporarilyNotAvailable)
                    UdsTx -> UdsTx: Validate CP_RC94Handling
                    note right: Sleep CP_RC94RequestTime,\nthen retransmit
                    UdsTx -> Transport: Retransmit request
                    Transport -> ECU: Diagnostic Message
                    ECU -> Transport: Final response
                    Transport -> UdsTx: TransportResponse::UdsResponse
                end
            end

        else Non-pending NRC or positive response
            Classify -> Transport: TransportResponse::UdsResponse(ServicePayload)
            Transport -> UdsTx: ServicePayload {data, addresses}
            note right: Direct final response,\nno retry needed
        end

        == UDS Service Layer Interpretation ==
        UdsTx -> UdsSvc: Ok(ServicePayload)

        alt Positive response
            UdsSvc -> UdsSvc: Match by SID + 0x40
            UdsSvc --> Caller: Decoded response
        else Negative response (NRC)
            UdsSvc -> UdsSvc: as_nrc() or\nextract_nrc_from_raw_data()
            note right: Returns MappedNRC\n{code, description, SID}
            UdsSvc --> Caller: MappedNRC result
        end
        @enduml


Tester Present
^^^^^^^^^^^^^^

.. arch:: UDS Tester Present
    :id: arch~uds-tester-present
    :links: testset~uds-tester-present-recovery
    :status: draft

    The CDA maintains active diagnostic sessions with ECUs by periodically sending UDS
    Tester Present (``0x3E``) messages. Tester present generation is driven by the lock
    lifecycle: tasks are started when locks are acquired and stopped when locks are
    released.

    **Lock-Driven Lifecycle**

    Tester present tasks are tied to the SOVD lock mechanism:

    - **Component (ECU) lock**: Acquiring a lock on a single ECU starts a **physical**
      tester present task for that ECU, sending to the ECU's physical address.
    - **Functional group lock**: Acquiring a lock on a functional group starts
      **functional** tester present tasks for each gateway ECU in the group, sending to
      each gateway's functional address. For every covered ECU on which the same client
      already holds a component lock, the component lock's physical tester present task
      is stopped once the functional group lock's acquisition commits, and the component
      lock is permanently handed to the functional group lock: it is released together
      with the functional group lock (see below) rather than starting its own physical
      tester present again.
    - **Vehicle lock**: Does not start any tester present tasks.
    - **Component lock under an owned functional group lock**: A component lock created
      while the same client already holds a functional group lock covering that ECU
      starts no physical tester present task.

    If ``CP_TesterPresentHandling`` is set to "Disabled" (0) for an ECU, no tester present
    task is started for that ECU regardless of the lock type.

    When a lock is released, the associated tester present tasks are stopped and the
    ECU's session and security access state are reset. Releasing, expiring, or preempting
    a functional group lock also releases every component lock of the same client whose
    physical tester present it replaced, running their tester present stop and
    session/security reset as well. Releasing or expiring one of those component locks on
    its own, while the functional group lock still covers that ECU, stops no tester
    present task and resets no session/security state; the functional group lock still
    owns both until it is itself released.

    **Duplicate Prevention**

    Tester present state is tracked in a single map, keyed by `(type, ECU)`, where each
    entry is either actively running or suspended (see **Communication Disable and
    Re-enable** below). Before starting a new task, the system checks whether an entry
    already exists for that key. Only one tester present task (physical or functional) can
    be active per ECU at any time; acquiring a functional group lock enforces this by
    stopping the component lock's entry for a covered ECU once the functional group's own
    entry is running.

    **Task Implementation**

    Each tester present task is a background async task that runs a periodic loop:

    1. Wait for the configured interval (``CP_TesterPresentTime``, default 2 seconds).
    2. Construct the tester present message from ``CP_TesterPresentMessage`` and send it
       through the standard UDS send path.
    3. If ``CP_TesterPresentReqResp`` indicates a response is expected, await and validate
       the response.
    4. If sending takes longer than the interval, log an error and continue.

    The interval uses a delay-on-miss strategy: if a tick is missed (e.g., due to slow
    sending), the next tick is delayed rather than bursting to catch up.

    **Message Format**

    The tester present message is constructed from ``CP_TesterPresentMessage`` (default:
    ``[0x3E, 0x00]``). When ``CP_TesterPresentReqResp`` indicates no response is expected,
    the suppress-positive-response bit (``0x80``) is OR-ed onto the sub-function byte,
    producing ``[0x3E, 0x80]``. In this mode the message is sent with
    ``expect_response = false``, meaning the CDA does not await a UDS-level response.
    When a response is expected,
    the message is sent as-is and the CDA validates the response against
    ``CP_TesterPresentExpPosResp`` and ``CP_TesterPresentExpNegResp``.

    The target address depends on the tester present type:

    - **Physical** (ECU lock): Sent to the ECU's physical logical address.
    - **Functional** (functional group lock): Sent to the ECU's functional logical address.

    **Functional Group Resolution**

    When starting functional tester present, the system resolves the functional group to
    its member ECUs and starts individual tester present tasks for each **gateway** ECU
    in the group (ECUs whose logical address equals their gateway address). Each gateway
    receives its own dedicated background task sending to that gateway's functional address.

    **Error Handling**

    - Tester present NRCs received from the transport layer are logged at debug level but
      do not cause task termination. The tester present task continues sending on the next
      interval.
    - Send failures (e.g., connection loss) are handled by the standard UDS send path,
      which may trigger transport-level connection recovery. The tester present task
      continues attempting to send on subsequent intervals.

    **COM Parameter Usage**

    All tester present COM parameters are loaded from the diagnostic database per ECU. The
    tester present task evaluates them as follows:

    - ``CP_TesterPresentTime`` -- The sending interval in microseconds (default:
      2,000,000 µS = 2 s). The periodic loop waits this duration between sends.
    - ``CP_TesterPresentHandling`` -- Controls whether tester present messages are
      generated. When set to "Disabled" (0), no tester present task shall be started for
      the ECU even when a lock is held. When set to "Enabled" (1, default), tester present
      messages are generated normally.
    - ``CP_TesterPresentAddrMode`` -- Addressing mode for tester present messages. When
      set to "Physical" (0, default), messages are sent to the ECU's physical logical
      address. When set to "Functional" (1), messages are sent to the ECU's functional
      logical address. The lock type takes precedence: functional group locks always use
      functional addressing regardless of this parameter.
    - ``CP_TesterPresentReqResp`` -- Whether a UDS-level response is expected. When set
      to "No response expected" (0), the suppress-positive-response bit (sub-function
      ``0x80``) is set on the message and the task does not await a UDS-level response.
      When set to "Response expected" (1, default), the task awaits a response and
      validates it against the expected positive and negative response patterns.
    - ``CP_TesterPresentSendType`` -- Sending strategy. When set to "Fixed periodic" (0),
      tester present messages are sent at the configured interval regardless of other bus
      activity. When set to "On idle" (1, default), tester present messages are sent only
      when no other diagnostic communication has occurred on the connection within the
      interval defined by ``CP_TesterPresentTime``.
    - ``CP_TesterPresentMessage`` -- The raw message bytes for the tester present request
      (default: ``[0x3E, 0x00]``). When ``CP_TesterPresentReqResp`` indicates no response
      expected, the suppress-positive-response bit is OR-ed onto the sub-function byte
      (e.g., ``[0x3E, 0x00]`` becomes ``[0x3E, 0x80]``).
    - ``CP_TesterPresentExpPosResp`` -- Expected positive response bytes (default:
      ``[0x7E, 0x00]``). Used to validate the ECU response when ``CP_TesterPresentReqResp``
      indicates a response is expected.
    - ``CP_TesterPresentExpNegResp`` -- Expected negative response prefix (default:
      ``[0x7F, 0x3E]``). When a negative response is received, it is logged but does not
      cause the tester present task to stop.

    **Communication Disable and Re-enable**

    The tester present map (see **Duplicate Prevention** above) is the single record of
    tester present state: there is no separate snapshot. Each entry is either `Running`
    (the task is actively sending) or `Suspended` (communication is disabled, so nothing
    is sent, but the entry is kept so the task can be resumed).

    When communication is disabled, the ``deinitialize`` lifecycle hook aborts every
    `Running` entry's task and turns the entry `Suspended`; no entry is ever removed by
    this step. When a lock is released while communication is disabled, its entries are
    removed regardless of whether they are `Running` or `Suspended`, which is what makes
    the release effective immediately: a later resume only ever considers entries still
    present in the map.

    Suspended entries are not resumed by the ``initialize`` lifecycle hook: the
    communication state is still `Enabling` at that point, so a send would be refused as
    not-ready. They are resumed by the ``on_enabled`` lifecycle hook, which the
    communication lifecycle runs only after it has published `Enabled`, and always before
    it processes any later lifecycle operation. A disable requested in the meantime
    therefore suspends the entries only after the resume has finished. The resume reads
    the map under its lock and resumes only the entries that are still `Suspended`, so a
    lock released while communication was disabled or still enabling is honored. If the
    activation never reaches `Enabled`, or a disable has already been claimed when
    ``on_enabled`` runs, the entries are left `Suspended` for the next activation.
    Shutting the UDS manager down clears the map, so nothing is resumed afterwards.

    Session and security access resets follow the same pattern. Pending resets are kept
    per ECU, each either `Scheduled` (a task resets the ECU once its delay has passed) or
    `Deferred`. A reset that is due while communication is not enabled, for example
    because a lock expired, sends nothing and requests no activation; it is recorded as
    `Deferred` and reported to the caller as deferred. ``on_enabled`` turns every
    `Deferred` reset into a `Scheduled` one without delay, so the UDS round-trips do not
    hold up the communication lifecycle; if communication is disabled again before it
    runs, the reset is deferred again. Setting the session or security access
    successfully discards a `Deferred` reset for that ECU, so a stale reset cannot
    overwrite a newer state.

    .. note::

      The runtime resolves ``CP_TesterPresentTime``, ``CP_TesterPresentMessage``, and
      ``CP_TesterPresentReqResp`` per ECU. Messages shorter than a service ID and
      sub-function fall back to ``[0x3E, 0x00]``; ``CP_TesterPresentReqResp`` controls
      suppress-response bit ``0x80``. Other tester present COM parameters remain unused;
      sending is fixed-periodic and lock-driven.

    .. uml::
        :caption: Tester Present -- Component Lock

        @startuml
        skinparam backgroundColor #FFFFFF
        skinparam sequenceArrowThickness 2

        participant "SOVD\nLock Manager" as LM
        participant "CDA\n(UDS Layer)" as UDS
        participant "Transport\n(DoIP / CAN)" as Transport
        participant "ECU" as ECU

        LM -> UDS: acquire component lock (ECU)
        UDS -> UDS: check_tester_present_active(ECU)
        note right: No existing task found

        UDS -> UDS: Start physical TP task\n(interval = CP_TesterPresentTime)
        activate UDS #LightBlue

        loop Every CP_TesterPresentTime
            UDS -> Transport: [0x3E, 0x00] to ECU\nphysical address
            Transport -> ECU: Tester Present
            ECU --> Transport: [0x7E, 0x00]
            Transport --> UDS: Tester Present Response
        end

        note over LM, ECU: This shows the typical flow.\nActual message content, timing, and response\nhandling depend on the CP_TesterPresent*\ncommunication parameters.

        LM -> UDS: release component lock (ECU)
        UDS -> UDS: Stop physical TP\ntask for ECU
        deactivate UDS
        @enduml

    .. uml::
        :caption: Tester Present -- Functional Group Lock

        @startuml
        skinparam backgroundColor #FFFFFF
        skinparam sequenceArrowThickness 2

        participant "SOVD\nLock Manager" as LM
        participant "CDA\n(UDS Layer)" as UDS
        participant "Transport\n(DoIP / CAN)" as Transport
        participant "ECU A\n(Gateway)" as ECUA

        LM -> UDS: acquire functional group lock
        UDS -> UDS: Resolve group to\ngateway ECUs

        UDS -> UDS: Start functional TP task\nfor ECU A (gateway)
        activate UDS #LightGreen

        loop Every CP_TesterPresentTime
            UDS -> Transport: [0x3E, 0x80] to ECU A\nfunctional address
            Transport -> ECUA: Tester Present
            ECUA --> Transport: ACK
        end

        LM -> UDS: release functional group lock
        UDS -> UDS: Stop functional TP\ntask for ECU A
        deactivate UDS
        @enduml


Functional Communication
^^^^^^^^^^^^^^^^^^^^^^^^^

.. arch:: UDS Functional Communication
    :id: arch~uds-functional-communication
    :links: testset~uds-functional-communication-can
    :status: draft

    The CDA supports functional group communication, where a single UDS request is sent
    to multiple ECUs simultaneously using functional addressing. ECUs are grouped by their
    gateway, and each gateway receives one functional request with responses collected from
    all ECUs behind it in parallel.

    **Functional Group Resolution**

    A functional group is resolved to its member ECUs from the diagnostic database. The
    following filters are applied:

    - Only physical ECUs are included (virtual/description ECUs are excluded).
    - Only ECUs that are currently online (detected during vehicle identification) are
      included.

    **Grouping by Gateway**

    ECUs in the functional group are grouped by their gateway logical address:

    - An ECU whose logical address equals its gateway address is the **gateway ECU** itself.
      It provides the UDS parameters, tester address, and functional address for its group.
    - ECUs whose logical address differs from their gateway address are placed **behind**
      the corresponding gateway.

    Each gateway group produces one diagnostic request targeted at the gateway's functional
    address (e.g., ``CP_DoIPLogicalFunctionalAddress`` for DoIP gateways).

    **Parallel Gateway Communication**

    When a functional group spans multiple gateways, the CDA sends to all gateways in
    parallel. For each gateway, the flow is:

    1. Construct a ``ServicePayload`` with the gateway's tester address as source and the
       functional address as target.
    2. Send the diagnostic message once to the gateway via the transport layer.
    3. Wait for responses from all expected ECUs behind the gateway, in parallel.

    **Response Collection**

    After the gateway forwards the functional request, the transport layer
    demultiplexes incoming responses by source address. Each ECU behind the gateway has its
    own receive channel, allowing responses to be collected concurrently. ECUs that do not
    respond within ``CP_P6Max`` are reported as individual timeout errors.

    **No NRC Handling on Functional Path**

    Unlike physical (unicast) communication, the functional communication path does not
    implement UDS-level NRC 0x21/0x78/0x94 handling. NRC responses on the functional path
    are returned as-is to the caller.

    **CAN Transport**

    The UDS layer asks the transport router which transport each ECU is pinned or bound to
    (without probing it) and groups the ECUs by that transport first. ECUs bound to CAN or
    K-Line do not take part in the grouping by gateway address, also when their database
    carries ``DoIP`` addressing; CAN-only databases share the fallback logical address
    anyway. The ECUs bound to CAN go into one extra group that is sent once, and so do the
    ECUs bound to K-Line. ECUs bound to ``DoIP``, or not bound yet, are grouped by gateway
    address. The ECUs of the group are processed in name order, so the grouping does not
    depend on map order: of several online ECUs with the same request lock key, the first by
    name is used, and the others are logged and reported with a resource error. The group
    takes the longest ``CP_P6Max`` of its ECUs as timeout and its other parameters from the
    first ECU by name, so they do not depend on map order.

    The UDS layer names the transport of every group in the transmission parameters
    (``CAN`` or ``K-Line`` for these groups, ``DoIP`` for the gateway groups). The router
    sends the request to that transport only; if it is not configured, the request fails
    instead of being sent over another transport. Functional communication over K-Line is
    not implemented yet, so the router rejects a K-Line group as not supported without
    using any gateway, and every ECU of that group gets this error.

    The response window and the rule for silent ECUs are shared with ``DoIP``
    (``functional_response_window`` and ``record_functional_silence`` in
    ``cda-interfaces``).

    The CAN gateway then:

    1. Rejects requests that do not fit into one ISO-TP single frame (7 bytes with classic
       CAN and normal addressing).
    2. Resolves the CAN addressing of every expected ECU and the functional ID from one
       snapshot of the CAN topology. Unknown or undiscovered ECUs are skipped, as on
       ``DoIP``. ECUs with extended addressing are reported as not supported, as the
       functional frame is sent with normal addressing.
    3. Opens one ISO-TP socket per ECU on its physical request/response IDs without sending
       anything, so that no early response is missed. Only the first ECU by name whose
       socket opens gets a response ID of an interface: two sockets on it would both receive
       every answer and both send flow control for a segmented one. An ID whose socket
       failed to open stays free for the next ECU. This also covers ECUs whose request lock
       keys differ, e.g. two databases with ``DoIP`` addressing describing the same CAN
       node. The others are logged and reported with a resource error.
    4. Sends the request once on the functional ID, using the same broadcast socket as the
       functional tester present.
    5. Reads the response of every ECU in parallel within the response window (the full
       timeout, or the short window when the positive response is suppressed). The first
       frame answering the sent service is returned as it is, negative responses included;
       frames answering another service are dropped, but reported as a reply of the ECU,
       as on the physical CAN path.
    6. Returns one result per ECU, with the ECU's logical address from the CAN topology as
       source address. Silence, also of a skipped ECU, is a timeout error only when a
       positive response is expected.

    .. uml::
        :caption: UDS Functional Communication Flow

        @startuml
        skinparam backgroundColor #FFFFFF
        skinparam sequenceArrowThickness 2

        participant "Caller" as Caller
        participant "CDA\n(UDS Layer)" as UDS
        participant "Transport\n(DoIP Gateway 1)" as GW1
        participant "ECU A\n(behind GW1)" as ECUA
        participant "ECU B\n(behind GW1)" as ECUB
        participant "Transport\n(DoIP Gateway 2)" as GW2
        participant "ECU C\n(behind GW2)" as ECUC

        == Resolve Functional Group ==
        Caller -> UDS: Functional group request
        activate UDS
        UDS -> UDS: Resolve group to\nonline ECUs
        UDS -> UDS: Group ECUs by\ngateway address

        == Parallel Send to Gateways ==
        par Gateway 1
            UDS -> GW1: Diagnostic Message\n[functional_addr, UDS request]
            GW1 --> UDS: ACK

            par Collect Responses
                GW1 -> ECUA: Forward UDS request
                GW1 -> ECUB: Forward UDS request
                ECUA --> GW1: UDS response
                GW1 --> UDS: Response (ECU A)
                ECUB --> GW1: UDS response
                GW1 --> UDS: Response (ECU B)
            end

        else Gateway 2
            UDS -> GW2: Diagnostic Message\n[functional_addr, UDS request]
            GW2 --> UDS: ACK

            GW2 -> ECUC: Forward UDS request
            ECUC --> GW2: UDS response
            GW2 --> UDS: Response (ECU C)
        end

        UDS --> Caller: Aggregated results\n{ECU A: response, ECU B: response,\nECU C: response}
        deactivate UDS

        note right of Caller: ECUs that do not respond\nwithin CP_P6Max are reported\nas individual timeouts
        @enduml
