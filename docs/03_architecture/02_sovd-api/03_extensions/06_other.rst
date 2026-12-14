.. SPDX-FileCopyrightText: 2025 Copyright (c) Contributors to the Eclipse Foundation
..
.. See the NOTICE file(s) distributed with this work for additional
.. information regarding copyright ownership.
..
.. This program and the accompanying materials are made available under the
.. terms of the Apache License Version 2.0 which is available at
.. https://www.apache.org/licenses/LICENSE-2.0
..
.. SPDX-License-Identifier: Apache-2.0

ECU Variant Detection
---------------------

.. arch:: ECU Variant Detection via SOVD-API
    :id: arch~sovd-api-ecu-variant-detection
    :status: draft
    :links: dimpl~sovd-api-ecu-variant-detection

    **Motivation**

    Some ECUs have different variants, which support different functionality. To provide the correct functionality,
    the CDA needs to be able to detect the variant in use. This variant may change at any point due to the nature of
    the ECUs software. Clients may need to trigger this explicitly to ensure correct functionality.

    **Variant Detection Trigger**

    A PUT on the path ``/components/{ecuName}`` must trigger a variant detection

    The request needs a valid token and write access to the ECU: the caller must hold a vehicle, ECU or
    functional group lock that covers the ECU, and no other client may hold one. Variant detection sends UDS
    requests and changes the ECU state other clients rely on, so it is treated like any other ECU write.
    .. uml:: /03_architecture/02_sovd-api/03_extensions/images/ecu_variant_detection.puml

Reverse Proxy Support
---------------------

.. arch:: Links Behind a Reverse Proxy
    :id: arch~sovd-api-reverse-proxy
    :status: draft
    :links: dimpl~sovd-api-reverse-proxy-links, dimpl~sovd-api-reverse-proxy-trusted, testset~sovd-api-reverse-proxy

    **Motivation**

    The CDA can run behind any reverse proxy, e.g. an ingress, a TLS terminator or the OpenSOVD gateway. The
    absolute URLs it hands out (``href`` fields, ``Location`` headers, the ``servers`` entry of the OpenAPI
    document) must be the ones the client used, not the internal address and scheme of the CDA listener, which
    does not terminate TLS itself.

    **Scheme and host**

    Every link is built by one component from the incoming request. Host and scheme are resolved
    independently, each from the first of its sources that carries a valid value:

    .. list-table:: Sources of host and scheme
       :header-rows: 1

       * - Source
         - Host
         - Scheme
       * - ``Forwarded`` (RFC 7239)
         - ``host=`` of the last element
         - ``proto=`` of the last element
       * - ``X-Forwarded-Host`` / ``X-Forwarded-Proto``
         - last ``X-Forwarded-Host`` value
         - last ``X-Forwarded-Proto`` value
       * - ``Host`` header
         - ``Host``
         - ``http``
       * - Authority of the request URI
         - authority
         - ``http``

    The last ``Forwarded`` element and the last comma-separated ``X-Forwarded-*`` value are the ones the
    trusted proxy appended, so a proxy must append its values to incoming forwarding headers, not prepend
    them. Only ``http`` and ``https`` are accepted as scheme, any other value (e.g. ``ftp``) is ignored. A
    host that is not a plain ``host[:port]`` is ignored, and so is a malformed last ``Forwarded`` element.

    The forwarding headers are evaluated by ``opensovd_server::forwarded`` of opensovd-core, the code the
    OpenSOVD gateway uses, so both build the same links behind the same proxy.

    A path prefix added by the proxy is not derived from request headers (``X-Forwarded-Prefix`` is not
    evaluated), the base path is configured with ``[sovd_api] base_path`` instead.

    **Trusted proxies**

    Any client that can reach the CDA can send forwarding headers and thereby choose the links in the
    responses. The option ``[server] trusted_proxies`` is a list of IP addresses and CIDR ranges
    (e.g. ``["10.0.0.1", "192.168.0.0/16", "fd00::/8"]``):

    * Option set: ``Forwarded``, ``X-Forwarded-Host`` and ``X-Forwarded-Proto`` count only for requests whose
      TCP peer address is in the list. For all others the ``Host`` header and the scheme ``http`` are used.
      IPv4-mapped IPv6 peers (dual-stack listener) are matched against the IPv4 ranges.
    * A listener without a peer address, i.e. a Unix domain socket, never matches. With the option set, its
      requests do not get forwarding headers applied.
    * Option not set (default): the headers are believed from every client. This is how the CDA behaved
      before the option existed and keeps existing deployments working. Set the option whenever clients can
      reach the CDA without passing the proxy.

    .. code-block:: toml

       [server]
       trusted_proxies = ["10.0.0.1", "192.168.0.0/16"]

Binary Encoding
---------------

.. arch:: Configurable Binary Encoding of A_BYTEFIELD Values
    :id: arch~sovd-api-binary-encoding
    :status: draft
    :links: dimpl~sovd-api-binary-encoding-type, dimpl~sovd-api-binary-encoding-selection, dimpl~sovd-api-binary-encoding-config, testset~sovd-api-binary-encoding

    **Motivation**

    ISO 17978-3 represents binary data (``A_BYTEFIELD``) as base64 (format ``byte``). Some offboard testers
    and humans debugging the API prefer hexadecimal data, see :ref:`requirements_sovd_api_bytefield_as_hex`.

    **Encodings**

    .. list-table:: Binary encodings
       :header-rows: 1

       * - Encoding
         - JSON schema format
         - Output
         - Accepted input
       * - ``base64`` (default)
         - ``byte``
         - RFC 4648 standard alphabet with padding, e.g. ``AQI=``
         - Standard or URL safe alphabet, padding optional
       * - ``hex``
         - ``hex``
         - Upper case, ``0x`` prefixed bytes separated by spaces, e.g. ``0x01 0x02``
         - Tokens separated by spaces or commas, ``0x`` prefix optional, e.g. ``0102``, ``01,02``

    **Selection**

    The default encoding is configured in the server section, independent of the transport (TCP or Unix
    domain socket):

    .. code-block:: toml

       [server]
       binary_encoding = "base64"  # or "hex"

    A client can override the default per request with the query parameter
    ``x-sovd2uds-binary-encoding=base64|hex`` (value case-insensitive). An unknown or repeated value is
    rejected with ``400 Bad Request``. The configured default is attached to every request by the HTTP server,
    so routes registered later (e.g. by plugins via the dynamic router) use it as well.

    .. uml:: /03_architecture/02_sovd-api/03_extensions/images/binary_encoding.puml

    **Scope**

    The selected encoding applies to all ``A_BYTEFIELD`` values the SOVD-API exchanges with the client:

    * Request parameters, including nested structures and END-OF-PDU-FIELDs
    * Response parameters, including nested and repeating structures
    * Security access seeds and keys, authentication parameters
    * DTC extended and snapshot data
    * Raw UDS request and response of ``/genericservice`` in JSON form, see :need:`arch~sovd-api-generic-service`
    * JSON schemas returned with ``include-schema``: ``A_BYTEFIELD`` values are described as ``string`` with the
      format of the selected encoding, their ``default`` values are converted into that encoding

    The online capability description (``/docs``) does not accept query parameters (ISO 17978-3 §7.5.2) and
    is therefore independent of the selected encoding: ``A_BYTEFIELD`` values are described as ``anyOf`` all
    supported encodings, each alternative with its own ``format`` and converted ``default``. ``anyOf`` is used
    instead of ``oneOf`` because ``format`` is only an annotation in JSON schema and a value can be valid in
    several encodings.

    Values originating from the diagnostic database (physical default values, coded constants, variant
    detection patterns) are always interpreted as hex, independent of the selected encoding. Internal callers
    that build parameters programmatically use hex as well.

    **Asynchronous Executions**

    Results of asynchronous operations are stored and may be queried later with a different encoding than the
    request that started the execution. Since ``A_BYTEFIELD`` values cannot be identified in already mapped
    JSON, the decoded UDS response is stored instead and mapped to JSON when it is read, in the encoding of the
    reading request. Each request maps the response once, independent of the number of supported encodings.
