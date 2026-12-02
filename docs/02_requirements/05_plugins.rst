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

.. _requirements-plugins:

Plugins
=======

API
---

The plugin system API must support the following use-cases. An available plugin
hook is not, by itself, a general HTTP interception contract: each hook has only
the authority and request context explicitly assigned to its plugin type.

* Plugins must be able to utilize all the APIs in the CDA.
* Plugins must be able to access and modify a SOVD-request-context

Communication Lifecycle Plugins
-------------------------------

The communication lifecycle plugin is an authoritative startup-selected facade,
not a generic HTTP interceptor. Its synchronous restricted-request hook may
trigger nonblocking deferred communication enablement, but it cannot select,
delay, replace, or mutate the denial response. HTTP protections are separately
owned opaque resources; no plugin hook receives an identifier or authority to
lift another owner's protection.

A future generic request/response interception extension may provide a Tower
finalizer that observes requests and downstream responses. That extension must
remain separate from communication lifecycle authority and HTTP-protection
ownership. It must not use response customization to grant cross-owner
protection mutation authority.

.. _requirements-plugins-security:

Security Plugin
----------------

.. req:: Security Plugin - Authentication
    :id: req~plugin-security-authentication
    :links: arch~plugin-security-core-traits
    :status: draft

    A SOVD security plugin must be able to:

    * Validate and verify the JWT token from incoming HTTP requests
    * Utilize additional headers from the request
    * Reject the incoming request
    * Enhance the SOVD-request-context with data, this context can then be used in other addons


.. req:: Security Plugin - Service Validation
    :id: req~plugin-security-validate-service
    :links: arch~plugin-security-validate-service
    :status: draft

    A SOVD security plugin must be able to validate a resolved diagnostic service request against
    security policy before it is executed, and reject it if it is not allowed.


.. req:: Security Plugin - Request Send Authorization
    :id: req~plugin-security-validate-request-send
    :links: arch~plugin-security-validate-request-send
    :status: draft

    A security plugin must be able to authorize, immediately before transmission, whether a fully
    resolved UDS request (addressed to a single ECU or sent functionally/broadcast to multiple ECUs)
    is currently allowed to be sent.

    This determination must be customizable by the vendor, since it may depend on proprietary,
    vendor-specific state that is not known to the CDA core (e.g. state obtained through a
    vendor-specific API external to the CDA).

    To make this determination, the plugin must be given:

    * The authentication token/credentials of the caller that triggered the request.
    * The current holder of the relevant lock (vehicle, functional group, or ECU/component lock,
      see :need:`req~sovd-api-lock-api`), if any.

    If the plugin rejects the request, the request must not be transmitted to the ECU, and the
    rejection must be reported as a distinct "request not allowed" outcome, separate from the
    outcome of :need:`req~plugin-security-validate-service`.

    The plugin must be able to return parameters with the rejection (e.g. why the request was
    denied), which must be reported to the client together with the "request not allowed"
    outcome.

    **Rationale**

    Some vendors require diagnostic requests to be gated on state that only the vendor's own systems
    can evaluate (e.g. vehicle safety state, proprietary lock/ownership state). Since this state is
    not standardized, the decision must be delegated to a vendor-provided plugin implementation rather
    than being hard-coded in the CDA core.


.. note::
   The security plugin authenticates SOVD clients on the HTTP level (e.g. JWT). This is
   independent of the UDS service Authentication (SID 29\ :sub:`16`), which authenticates a
   client towards an ECU, see :need:`req~sovd-api-authentication-modes`. The plugin may
   still allow or reject ``PUT /modes/authentication`` requests like any other request.

Paths
-----

A SOVD plugin must be able to:

* Add paths to the SOVD-API, and handle them
* Restructure existing path structures
* Modify existing path structures to run different code

UDS
---

An UDS plugin must be able to intercept UDS requests before they are sent to the ECU
(see :need:`req~plugin-security-validate-request-send`) and intercept UDS responses.

DoIP
----

A DoIP plugin must be able to:

* Intercept DoIP requests before they are sent to the ECU
* Intercept DoIP responses



Diagnostic Database Update Plugin
---------------------------------

.. req:: Diagnostic Database Update Plugin
    :id: req~plugin-diagnostic-database-update
    :links: arch~plugin-diagnostic-database-update
    :status: draft

    A diagnostic database update plugin must be available. It must provide an SOVD-API allowing clients to
    update the diagnostic database of the CDA atomically, meaning all provided files for the update are updated at
    the same time, and any failure during the update process fails the entire update, rolling back to the previous
    state of the diagnostic database.

    The plugin must be able to update the diagnostic database without restarting the CDA.


.. req:: Diagnostic Database Update Plugin - Authentication
    :id: req~plugin-diagnostic-database-update-authentication
    :links: arch~plugin-diagnostic-database-update
    :status: draft

    The diagnostic database update plugin must ensure that only authorized clients can update the diagnostic database.

    The exact mechanism (i.e. are calls to the endpoints allowed) must be providable to the plugin.


.. req:: Diagnostic Database Update Plugin - Verification
    :id: req~plugin-diagnostic-database-update-verification
    :links: arch~plugin-diagnostic-database-update
    :status: draft

    The diagnostic database update plugin must be able to verify the integrity of the mdd files before they are
    being used by the CDA.

    The exact mechanism (e.g. signature & hash verification) must be providable to the plugin.


.. req:: Diagnostic Database Update Plugin - Downgrade Protection
    :id: req~plugin-diagnostic-database-update-downgrade-protection
    :links: arch~plugin-diagnostic-database-update
    :status: draft

    The diagnostic database update plugin must have the option to prevent downgrades of the diagnostic database,
    meaning that it can prevent applying an update which would lead to an older version of the diagnostic database
    being active than the currently active one.

    The exact mechanism (e.g. version determination, persistence of versions for deleted entries) must be
    providable to the plugin.

.. req:: Diagnostic Database Update Plugin - Safety
    :id: req~plugin-diagnostic-database-update-safety
    :links: arch~plugin-diagnostic-database-update
    :status: draft

    Updates to the diagnostic database must be safe, it must be ensured that the CDA can recover from
    power-cycles or crashes at any time during the update process, and that the CDA is not left in an unusable state.


DLT Logging Plugin
------------------

.. req:: DLT Logging
    :id: req~plugin-dlt-logging
    :links: arch~plugin-dlt-logging
    :status: draft

    The CDA must support logging to the AUTOSAR Diagnostic Log and Trace (DLT) system. When enabled, application
    tracing events must be forwarded to the DLT daemon running on the target system, allowing log capture and
    analysis with standard automotive DLT tooling.

    **Rationale**

    DLT is the standard logging mechanism used in automotive ECUs and HPCs. Supporting DLT output allows the CDA to
    integrate into existing vehicle logging infrastructure and enables field diagnostics with standard tools such as
    ``dlt-viewer``.


.. req:: DLT Logging - Compile-Time Feature Gate
    :id: req~plugin-dlt-logging-feature-gate
    :links: arch~plugin-dlt-logging
    :status: draft

    DLT logging support must be an optional compile-time feature. When the feature is not enabled, the DLT
    dependency must not be compiled, and DLT-related code must have zero runtime overhead.

    **Rationale**

    The DLT system library (``libdlt``) is not available on all target platforms. Compile-time gating ensures
    the CDA can be built and deployed on systems without DLT support, without any performance penalty.


.. req:: DLT Logging - Runtime Configuration
    :id: req~plugin-dlt-logging-runtime-configuration
    :links: arch~plugin-dlt-logging-configuration
    :status: draft

    When DLT logging support is compiled in, it must be possible to enable or disable DLT output at runtime
    through the application configuration. The following parameters must be configurable:

    * **Application ID** -- A short identifier (up to 4 characters) registered with the DLT daemon to identify this
      application.
    * **Application Description** -- A human-readable description of the application registered with the DLT daemon.
    * **Enabled** -- A toggle to enable or disable DLT output at startup.


.. req:: DLT Logging - Context Identification
    :id: req~plugin-dlt-logging-context-identification
    :links: arch~plugin-dlt-logging-context-annotation
    :status: draft

    Each subsystem of the CDA must be identifiable in the DLT output through a unique context identifier.
    The context identifiers must conform to the DLT protocol constraints (up to 4 ASCII characters) and allow
    DLT tooling to filter log messages by subsystem.

    **Rationale**

    DLT context IDs enable operators to filter and analyze logs for specific subsystems (e.g. communication,
    database loading, SOVD API) without having to parse log message content, which is a standard workflow in
    automotive log analysis.


.. req:: DLT Logging - Log Level Mapping
    :id: req~plugin-dlt-logging-log-level-mapping
    :links: arch~plugin-dlt-logging
    :status: draft

    Application log levels must be mapped to their corresponding DLT log levels, so that DLT-side filtering by
    severity works correctly.


Vehicle Topology Plugin
------------------------

.. req:: Vehicle Topology Plugin
    :id: req~plugin-vehicle-topology
    :links: arch~plugin-vehicle-topology-retrieval
    :status: draft

    A vehicle topology plugin must be available. It must provide an SOVD-API endpoint that returns the
    network structure of the vehicle, consisting of functional groups, gateways, and the ECUs reachable
    through them.

    While a ``networkreset`` execution is in progress, this endpoint must respond with ``409 Conflict``.


.. req:: Vehicle Topology Plugin - Reset
    :id: req~plugin-vehicle-topology-reset
    :links: arch~plugin-vehicle-topology-reset
    :status: draft

    It must be possible to reset the network structure via the ``networkreset`` operation, following the
    standard SOVD operations semantics (i.e. listed under ``/apps/sovd2uds/operations``, executed via
    ``POST /apps/sovd2uds/operations/networkreset/executions``, with the list of current execution
    identifiers queryable via ``GET /apps/sovd2uds/operations/networkreset/executions``, the status of a
    specific execution queryable via ``GET /apps/sovd2uds/operations/networkreset/executions/{id}``, and
    the execution terminable and removable via ``DELETE
    /apps/sovd2uds/operations/networkreset/executions/{id}``).

    Starting a ``networkreset`` execution requires the caller to already hold an exclusive vehicle lock,
    acquired independently beforehand. Diagnostic operations in progress prevent the reset from starting,
    including operations under functional or component locks. Functional or component locks held by the
    vehicle lock owner do not themselves prevent the reset from starting.


.. req:: Vehicle Topology Plugin - Reset with Persisted List Control
    :id: req~plugin-vehicle-topology-reset-clear-persisted
    :links: arch~plugin-vehicle-topology-reset-persistence
    :status: draft

    The ``networkreset`` operation execution must accept the following independent, optional input flags,
    both defaulting to ``true`` to preserve the existing behavior when omitted:

    - ``clear_persisted`` -- clear the persisted ECU topology (see :need:`req~dt-ecu-list-persistence`)
      before/regardless of running a new detection.
    - ``trigger_detection`` -- perform a live ECU detection run (VIR/VAM discovery and variant detection)
      as part of this execution.

    The resulting behavior depends on the combination of flags:

    - ``clear_persisted=true``, ``trigger_detection=true`` (default): the persisted topology is cleared,
      a full detection run is performed, and its results are persisted -- equivalent to the previously
      defined ``networkreset`` behavior.
    - ``clear_persisted=true``, ``trigger_detection=false``: the persisted topology is cleared. The
      execution itself performs no live detection and no vehicle communication; communication is taken
      down for the clear. Afterwards, communication continues per :need:`req~dt-deferred-initialization`
      (``init_mode``) as if no persisted topology had ever existed: in **Always** and
      **WhenNotPersisted** mode it returns to its state before the reset, so communication that was up
      is brought up again right after the clear with a new discovery; in **OnDemand** and **Disabled**
      mode it stays down until the respective trigger.
    - ``clear_persisted=false``, ``trigger_detection=true``: a live detection run is performed and its
      results are merged (persisted) into the existing persisted topology, without first removing entries
      for gateways/ECUs not seen during this run.
    - ``clear_persisted=false``, ``trigger_detection=false``: no operation is performed; this combination
      must be rejected as an invalid request.

    With DoIP, the live detection run broadcasts exactly one VIR, independent of ``[doip] discovery``
    (see :need:`req~doip-discovery-mode`). If the rediscovery does not complete such a VIR discovery, the
    execution must fail instead of completing.

    When ECU list persistence is configured as disabled (see :need:`req~dt-ecu-list-persistence`),
    ``clear_persisted`` has no observable effect (there is no persisted topology to clear), regardless of
    its value; only ``trigger_detection`` is meaningful in that configuration.

    **Rationale**

    Decoupling the clearing of persisted data from triggering live detection allows clients to, for
    example, discard stale persisted data without starting a detection themselves (clear only; with
    ``init_mode`` **OnDemand** or **Disabled** this leaves the CDA in a quiet state without vehicle
    communication), or refresh persisted data incrementally without discarding previously known entries
    (detect only).


.. req:: Vehicle Topology Plugin - Connect ECU
    :id: req~plugin-vehicle-topology-connect-ecu
    :links: arch~plugin-vehicle-topology-connect-ecu
    :status: draft

    The ``doip-connect-ecu`` operation, following
    the standard SOVD operations semantics, shall be available at
    ``POST /apps/sovd2uds/operations/doip-connect-ecu/executions``.
    It must accept the parameters ``ecu``, ``ip`` and ``protocol_version`` and shall provide
    a mechanism to establish a connection to a DoIP gateway ECU without utilizing VIR/VAM.
    Requests for an ECU that is not a gateway must be rejected with ``400 Bad Request``.

    The operation must only be available if it is built in (build feature ``doip-direct-connect``)
    and enabled by a configuration entry. If the configuration entry is set in a build without the
    operation, the CDA must log an error and continue without offering the operation.

    The operation must require the vehicle lock to be held by the requesting client.

    The operation must only ever establish a connection for an ECU that has none. An existing connection
    must never be changed or replaced by this operation, even if that connection is currently not active
    (e.g. because the gateway is offline). In that case, or if a connection for the ECU is currently
    being established, the request must be rejected with ``409 Conflict``.

    The time that establishing the connection may take must be limited. Neither a client giving up on the
    request nor a connection that is still being established may leave the connection in an
    inconsistent state, and the latter must not delay disabling communication or shutdown.

    After the connection has been established, routing activation, TLS upgrade and ECU identification
    must behave exactly as for a gateway that was discovered via VIR/VAM.

    **Rationale**

    For cases where VIR/VAM discovery is not possible or unreliable, a mechanism has to exist
    to connect an ECU directly on a given IP address.
