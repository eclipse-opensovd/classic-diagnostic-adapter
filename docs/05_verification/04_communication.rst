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

*************
Communication
*************

.. testset:: DoIP Vehicle Identification
    :id: testset~doip-vehicle-identification
    :links: test~doip-vam-connect-does-not-block-listener, test~doip-ipv6-loopback, test~doip-ipv6-groups, test~doip-ipv6-shared-port, test~doip-ipv6-vam-scope
    :status: draft

    Verifies that connecting to an announced gateway does not block the reception of
    further vehicle announcements. Covers IPv6 interface selection, multicast group
    membership, shared discovery ports and rejection of incorrect link-local scopes.

.. testset:: DoIP Spontaneous VAM Handling Mode
    :id: testset~doip-vam-handling-mode
    :links: test~doip-vam-handling-mode
    :status: draft

    Verifies the configured handling of spontaneous vehicle announcement messages.

.. testset:: DoIP Network Reset Rediscovery
    :id: testset~doip-discovery-mode-rediscovery
    :links: test~doip-discovery-mode-rediscovery-disabled, test~doip-discovery-mode-rediscovery-vam-only, test~doip-discovery-mode-rediscovery-ignores-a-reconnect-plan, itest~doip-discovery-mode-rediscovery-disabled, itest~doip-discovery-mode-rediscovery-vam-only
    :status: draft

    Verifies that the rediscovery of a network reset broadcasts one VIR under
    ``doip.discovery = Disabled`` and ``VamOnly``, also if a reconnect plan was stored meanwhile, and
    that later starts do not. The integration tests run with ``vam_handling_mode = Never``, so under
    ``VamOnly`` only the VIR of the reset can connect the gateways.

.. testset:: CAN Functional Communication
    :id: testset~uds-functional-communication-can
    :links: test~uds-functional-can-only-ecus-one-send, test~uds-functional-mixed-group, test~can-functional-routed-to-can, test~can-functional-payload-single-frame, test~can-functional-rejects-long-payload, test~functional-response-window, test~functional-silence-rule, test~can-functional-collect-answer, test~can-functional-nrc-returned-as-is, test~can-functional-silence, test~can-functional-record-results, test~can-functional-no-expected-ecus, test~can-functional-unknown-ecus-like-doip, test~can-functional-source-address, test~can-functional-rejects-extended-addressing, test~router-functional-to-can, test~router-functional-to-doip, test~router-functional-unavailable, test~router-ecu-transport, test~uds-functional-kline-group, test~router-functional-kline-unsupported, test~can-functional-duplicate-can-ids
    :status: draft

    Verifies functional requests over CAN: one send for all ECUs of a group bound to CAN, also
    next to a ``DoIP`` gateway group, routing by the transport the UDS layer names, the
    single-frame limit, the shared response window and silence rule, NRCs returned as they
    are, foreign frames counted as replies, extended addressing rejected, one listener per CAN
    response ID, ECUs bound to K-Line rejected as not supported instead of being sent over
    ``DoIP`` or CAN, and the per-ECU results.

.. testset:: DoIP Connection Management
    :id: testset~doip-connection-management
    :links: test~doip-cancelled-connect-writes-nothing, test~doip-cancelled-session-reports-nothing
    :status: draft

    Verifies that a cancelled connect or gateway session leaves no partial state behind.

.. testset:: Tester Present Recovery
    :id: testset~uds-tester-present-recovery
    :links: itest~tester-present-after-hard-reset, itest~tester-present-after-gateway-restart
    :status: draft

    Verifies that Tester Present resumes while an ECU lock is held after an ECU hard
    reset or a gateway restart.

.. testset:: UDS Request Permit Timeout
    :id: testset~uds-request-permit-timeout
    :status: draft

    Verifies the bounded wait for the per-ECU request permit:

    - An explicit ``CP_RequestPermitTimeout`` (diagnostic database or configuration,
      according to the com param precedence) is used as a fixed limit and overrides the
      holder deadline.
    - Without an explicit value, a waiting request waits until the holder deadline plus
      grace margin, computed from the holder's ``CP_RepeatReqCountApp`` and ``CP_P6Max``
      or its caller supplied timeout.
    - Entering NRC 0x21/0x78/0x94 handling extends the holder deadline by the matching
      completion timeout, and waiting requests re-evaluate their wait.
    - When the permit is handed to the next queued request, waiting requests follow the
      new holder deadline.
    - The total wait is capped at the configured maximum (e.g. behind unlimited NRC
      handling).
    - A request that times out while waiting fails with a timeout error and is not sent.
    - Multi-ECU (functional group) acquisitions wait for the latest holder deadline of the
      involved ECUs.
