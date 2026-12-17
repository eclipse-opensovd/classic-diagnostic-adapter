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

ADR-009: Logging and Tracing Guidelines
=======================================

.. adr:: Logging and Tracing Guidelines
    :id: adr~009-logging-guidelines
    :status: proposed
    :date: 2026-12-03

    .. rubric:: Context
       :heading-level: 2

    The CDA logs through ``tracing`` to the terminal, an optional log file, DLT and
    OpenTelemetry (OTel). The terminal and DLT are the primary outputs for analysis;
    OTel is used for deeper, request oriented analysis.

    A review of the logs of a mixed workload against the ECU simulator (reads,
    faults, routines, injected NRCs, timeouts, security access and flash download)
    showed:

    * Most ECU errors were invisible or without context at ``INFO``: a negative
      response with NRC ``0x35`` left no log line at all, a timeout only logged
      ``HTTP request failed`` without method, path, status or ECU, and the NRC
      itself was never named.
    * Normal operation produced ``WARN`` and ``ERROR`` lines: client errors (404)
      logged as ``ERROR``, missing SDGs as ``WARN`` on every component listing, a
      false ``ERROR`` on lock release and 41 ``ERROR`` lines at every start.
    * Single log lines carried full ``Debug`` dumps of up to 90 KB.
    * At ``DEBUG`` one data read produced about 20 lines including four separate
      timing breakdowns, and third-party crates (``h2``, ``tower``, ``tonic``) were
      enabled together with the CDA.
    * Every event was followed by one line per enclosing span, which breaks
      ``grep`` and log aggregation. DLT prefixes every message with all enclosing
      spans and their fields, so span names and fields directly cost readability.
    * OTel dropped spans at startup, because OpenAPI generation created about 1900
      spans, and all outputs shared one filter, so OTel could not be more detailed
      than the terminal.

    .. rubric:: Decision
       :heading-level: 2

    .. rubric:: Levels
       :heading-level: 3

    .. list-table::
       :header-rows: 1
       :widths: 10 45 45

       * - Level
         - Use for
         - Examples
       * - ``ERROR``
         - A fault of the CDA itself, or something an operator has to fix.
         - Invalid configuration, database not loadable, panicked task, HTTP 500.
       * - ``WARN``
         - ECU or communication problems that were not recovered.
         - Final negative response (HTTP 502), timeout (HTTP 504), retries
           exhausted, gateway connection lost, flash transfer aborted.
       * - ``INFO``
         - One short line per completed request and rare state changes.
         - Request summary, startup summary (versions, one line per loaded MDD with
           ECU and revision), gateway connected, ECU online or offline, variant
           changed, session or security access changed, communication enabled or
           disabled, health changed, lock acquired, released or expired, start and
           end of a flash transfer.
       * - ``DEBUG``
         - Decisions and one line per diagnostic exchange.
         - UDS request and response (with the number of ``0x78``/``0x21``/``0x94``
           responses), variant detection results, com param resolution.
       * - ``TRACE``
         - Protocol and task internals.
         - DoIP frames and acknowledgements, single ``0x21``/``0x94`` repetitions,
           timing breakdowns, state lookups.

    Client errors (HTTP 4xx) are not faults of the CDA; they appear only in the
    request summary.

    .. rubric:: Log once, where the error is handled
       :heading-level: 3

    An error is logged once, by the code that handles it: the request summary for
    HTTP requests, or the top of a background task. Lower layers return errors with
    their context (ECU, service, SID, NRC) instead of logging them, or log the
    detail at ``DEBUG``. ``#[tracing::instrument(err)]`` is not used.

    .. rubric:: Request summary
       :heading-level: 3

    Every HTTP request ends with exactly one line, including requests answered by
    the router itself (e.g. 404, 405 or the 408 of the request timeout). Only a
    request aborted by the client, which drops it before a response exists, gets no
    line. The line is at ``INFO`` for 2xx and 4xx,
    ``WARN`` for 502, 503 and 504 and ``ERROR`` for other 5xx. It contains method,
    path, status, duration and request id, and for failed requests the error message
    and, for negative responses, the NRC and SID. The request id is taken from the
    ``X-Request-Id`` header, or generated if the header is missing, and returned in
    the response. Generated ids are a counter with a random suffix
    (``002e-5f0c19a2``), so that they stay readable and do not repeat after a
    restart. Health checks are logged at ``TRACE`` only.

    .. rubric:: Messages
       :heading-level: 3

    * One line per event, no multi-line output; line breaks in messages and values
      are escaped (``\n``). A message is short and readable without its fields;
      fields carry the details.
    * No ``Debug`` dumps of structures; log the relevant values as fields.
    * Bytes are logged in one format, upper case hex without separators
      (``22F190``), truncated with the total length for long payloads.
    * NRCs are logged with value and name: a negative response as message
      followed by the name, e.g. ``22F190 -> 7F2231 (Request Out Of Range)``, a
      single NRC as ``0x31 (Request Out Of Range)``. The request summary has the NRC
      and SID as fields (``nrc=0x31 sid=0x22``), the name is in its error message.
    * DoIP gateways are identified by logical address and IP
      (``gateway=0x1000 gateway_ip=...``), not by an ECU name: ECUs sharing the
      address of a gateway are told apart only by variant detection.
    * Secrets (security access keys and seeds, authentication data, tokens) are
      never logged.
    * Data that may contain customer data, like the payload of UDS messages (e.g. the
      VIN) or HTTP bodies, is only logged if ``logging.log_sensitive_data`` is
      enabled (default ``false``, for development only). Otherwise UDS messages are
      logged with their SID and identifier only: SID and DID for data identifier
      services (``62F190..(20 bytes, redacted)``), SID, sub-function and routine id
      for routine control, SID and the first byte (usually the sub-function) for
      all others. Negative responses are logged complete. HTTP bodies are not
      logged. If enabled, request and response bodies of
      known, small size are logged at ``DEBUG``, except the bodies of security
      access, authentication, generic service and authorize requests, which may
      carry secrets.

    .. rubric:: Spans
       :heading-level: 3

    Spans are created at module boundaries only: HTTP request, UDS exchange,
    transport send, flash transfer, variant detection and long running tasks.
    Helper functions get no span, or one at ``TRACE``. Span fields are few and
    short (``skip_all`` and explicit fields), because terminal and DLT print them
    with every event. A span of a long running task started by a request is a child
    of the request span.

    If a client sends a W3C ``traceparent`` header, the request span continues the
    trace of the client, so the CDA spans appear in the trace of the client. As
    defined by W3C trace context, a client that does not sample its trace (flags
    ``00``) disables the export of the CDA spans of the request too.

    Tasks repeating the same exchange many times, like the blocks of a flash
    transfer, mark their span with ``otel.leaf = true``. OTel then gets no child
    spans of it and only its events at ``INFO`` and above; the details per
    repetition remain in the ``DEBUG`` output of terminal and DLT.

    Every span that starts a DLT context carries ``dlt_context = dlt_ctx!("...")``.
    Custom ``target`` values are not used, so that ``RUST_LOG`` filtering by module
    works.

    .. rubric:: Outputs and filters
       :heading-level: 3

    * Terminal, log file and DLT share one filter, ``RUST_LOG`` (default ``info``).
    * Terminal and log file print events only, no lines for span creation or
      closing; the span fields are appended to the events instead.
    * OTel has its own filter, ``logging.otel.filter`` (default ``debug``), so
      traces can be more detailed than the terminal.
    * Third-party crates are limited to ``warn`` by default; ``RUST_LOG`` can
      enable them explicitly, e.g. ``RUST_LOG=debug,h2=debug``.

    .. rubric:: Consequences
       :heading-level: 2

    * At ``INFO`` a healthy system logs a startup summary and one line per request;
      every failed request can be analyzed from its summary line.
    * ``DEBUG`` stays usable on the terminal and DLT, because it holds one line per
      diagnostic exchange instead of protocol internals.
    * Changing log levels or messages is part of reviews; new code follows this
      ADR.
