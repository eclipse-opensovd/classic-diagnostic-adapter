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

********
SOVD-API
********

.. testset:: HTTP Server Binding
    :id: testset~sovd-api-http-server
    :links: test~sovd-api-http-server-tcp-bind, test~sovd-api-http-server-unix-socket-bind, test~sovd-api-http-server-unix-socket-stale-cleanup, test~sovd-api-http-server-unix-socket-stale-cleanup-failure, itest~sovd-api-http-server-unix-socket
    :status: draft

    Verifies binding the SOVD-API to a TCP port or a Unix domain socket, including
    stale socket handling.

.. testset:: Version Endpoint
    :id: testset~sovd-api-version-endpoint
    :links: test~sovd-api-version-registrar, itest~sovd-api-version-endpoint, itest~sovd-api-version-info-endpoint
    :status: draft

    Verifies the ``version-info`` and ``data/version`` endpoints registered by the version
    registrar, including consistency between endpoints using the same registrar.

.. testset:: Component SDG/SDs
    :id: testset~sovd-api-component-sdgsd
    :links: itest~sovd-api-component-sdgsd, itest~sovd-api-component-alias-sdgsd, itest~sovd-api-component-data-sdgsd, itest~sovd-api-component-operations-sdgsd
    :status: draft

    Verifies retrieval of special data groups on ECU, data and operation level.

.. testset:: ECU Status and Restart
    :id: testset~sovd-api-ecu-status-restart
    :links: itest~sovd-api-ecu-status-restart, itest~sovd-api-ecu-restart-nrc
    :status: draft

    Verifies the ECU status and restart endpoints, including lock enforcement,
    request validation, successful reset and negative ECU responses.

.. testset:: Authentication Modes
    :id: testset~sovd-api-authentication-modes
    :links: itest~sovd-api-authentication-modes-pki, itest~sovd-api-authentication-modes-pki-bidirectional, itest~sovd-api-authentication-modes-challenge-response, itest~sovd-api-authentication-modes-rejected, itest~sovd-api-authentication-modes-expiration, itest~sovd-api-authentication-modes-nrc, itest~sovd-api-authentication-modes-invalid
    :status: draft

    Verifies the authentication endpoints for all supported authentication modes
    and their error cases.

.. testset:: Lock Acquisition Policy
    :id: testset~sovd-api-lock-acquisition-policy
    :links: test~sovd-api-lock-acquisition-policy-config, test~sovd-api-lock-acquisition-policy-validation, test~sovd-api-lock-acquisition-policy-handlers, itest~sovd-api-lock-acquisition-policy
    :status: draft

    Verifies configuration and enforcement of the lock acquisition policy.

.. testset:: Lock Maximum Expiration
    :id: testset~sovd-api-lock-max-expiration
    :links: test~sovd-api-lock-max-expiration-config, test~sovd-api-lock-max-expiration, test~sovd-api-lock-max-expiration-extend, test~sovd-api-lock-max-expiration-docs
    :status: draft

    Verifies that the maximum lock expiration defaults to 24 h, that 0 is rejected as
    configuration, and that a longer requested ``lock_expiration`` is rejected both when a
    lock is created and when it is extended, while the maximum itself is accepted. The
    capability description states the configured maximum for both requests.

.. testset:: Component Last Seen
    :id: testset~sovd-api-ecu-last-seen
    :links: itest~ecu-list-persistence-reuse
    :status: draft

    Verifies that the component details report the ``last_seen`` timestamp of an ECU.

.. testset:: Generic Service
    :id: testset~sovd-api-generic-service
    :links: test~sovd-api-generic-service-format, test~sovd-api-generic-service-hex-style, itest~sovd-api-generic-service, itest~sovd-api-generic-service-nrc
    :status: draft

    Verifies the ``/genericservice`` passthrough in JSON form (with base64 and hex binary encoding) and in
    ``application/octet-stream`` form, the selection of the format via ``Content-Type`` and ``Accept``, the
    mirrored hex notation, the passthrough of negative ECU responses and the rejection of invalid requests.

.. testset:: Binary Encoding
    :id: testset~sovd-api-binary-encoding
    :links: test~sovd-api-binary-encoding-codec, test~sovd-api-binary-encoding-selection, test~sovd-api-binary-encoding-config, itest~sovd-api-binary-encoding-security-access, itest~sovd-api-binary-encoding-invalid
    :status: draft

    Verifies encoding and decoding of ``A_BYTEFIELD`` values as base64 or hex, the configured default and
    the per request selection via the ``x-sovd2uds-binary-encoding`` query parameter.


.. testset:: Reverse Proxy Support
    :id: testset~sovd-api-reverse-proxy
    :links: test~sovd-api-reverse-proxy-scheme, test~sovd-api-reverse-proxy-precedence, test~sovd-api-reverse-proxy-invalid-scheme, test~sovd-api-reverse-proxy-trusted-peer, test~sovd-api-reverse-proxy-unset, test~sovd-api-reverse-proxy-tcp-peer, test~sovd-api-reverse-proxy-handler, test~sovd-api-reverse-proxy-config
    :status: draft

    Verifies that scheme and host of links come from ``Forwarded`` and ``X-Forwarded-*``, that only ``http``
    and ``https`` are accepted, and that the headers only count for peers in ``[server] trusted_proxies``
    (or from every peer if the option is not set).
