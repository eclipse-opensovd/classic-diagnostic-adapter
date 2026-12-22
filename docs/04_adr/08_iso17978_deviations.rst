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

ADR-008: Deliberate Deviations from ISO 17978-3
================================================

.. adr:: Deliberate Deviations from ISO 17978-3
    :id: adr~008-iso17978-deviations
    :status: proposed

    .. rubric:: Context
       :heading-level: 2

    The CDA implements the SOVD API as specified in ISO 17978-3. The conformance
    audit in classic-diagnostic-adapter#553 compares the wire model and routes with
    the standard table by table. Most departures it found are defects and are
    tracked for fixing in classic-diagnostic-adapter#600.

    A small number of departures are intentional. Each one is a point where the
    project has decided, for a stated reason, to keep behaviour the standard does
    not specify or specifies differently. Without a single record, such a departure
    is indistinguishable from an oversight: it is re-reported in every audit,
    re-argued in every review, and at risk of being "fixed" by a contributor who
    does not know the history.

    This ADR is that record. It lists every deliberate deviation, what the
    standard says, what the CDA does instead, why, and what a client has to expect.
    A departure that is not listed here is a defect.

    .. rubric:: Decision
       :heading-level: 2

    The CDA conforms to ISO 17978-3 except for the deviations recorded in this
    ADR. Each entry names the clause or table it departs from and the requirement
    that specifies the CDA behaviour, so that the requirement, the implementation
    and this record cannot drift apart silently.

    Adding a deviation requires a change to this ADR in the same pull request as
    the behaviour. Removing one requires removing it here as well.

    .. rubric:: Deviation 1: HTTP 423 for lock conflicts
       :heading-level: 3

    **Standard.** §7.17.1: a client accessing a resource that requires a lock it
    does not hold receives 409 (Conflicted). The same status is used when a lock
    cannot be acquired because the scope is already locked by a different client
    (Table 241).

    **CDA.** Both cases answer **423 (Locked)** with ``error_code:
    precondition-not-fulfilled`` and, when a vendor policy denied the request,
    ``vendor_code: lock-priority-denied``.

    **Reason.** Existing clients depend on 423. It is also the more specific
    signal: it separates "locked by another client" from the other 409 causes in
    Table 241 without the client having to inspect ``vendor_code``.

    **Client impact.** A generic SOVD client that handles only 409 will treat 423
    as an unexpected status. Clients written for the CDA should handle both.

    **Record.** :need:`req~sovd-api-lock-exclusivity`,
    :need:`req~sovd-api-lock-priority`.

    .. rubric:: Deviation 2: Custom properties are not prefixed
       :heading-level: 3

    **Standard.** §5.4.5 requires custom resources, collections and top-level
    resources to be named ``x-<ext>-<name>``, where ``<ext>`` identifies the
    source of the extension. §7.9.1 requires custom data categories to carry the
    prefix ``x-<ext>-``. The standard's own extension attributes
    (``x-sovd-unit``, ``x-sovd-tags``) follow the same form, which makes it the
    document's pattern for custom body attributes as well, although no clause
    mandates it there.

    **CDA.** The ``x-sovd2uds-`` prefix is used where it already exists and is
    not enforced on custom or free-text properties. Unprefixed or partially
    prefixed names remain: ``sdgs`` and ``x-errorsource`` as body attributes, the
    ``x-single-ecu-jobs`` collection, the ``genericservice`` resource of a
    component, and the ``parameters`` / ``errors`` attributes added to the
    asynchronous operation start response. Custom data
    categories are accepted as given.

    **Reason.** Renaming is a breaking change for every client that reads these
    names (for ``genericservice`` it changes the path), and the prefix does not change what a generic client can do with a
    property it does not know: it ignores it either way.

    **Client impact.** A client cannot rely on the ``x-`` prefix to recognise CDA
    extensions. The capability description and the OpenAPI document are the
    authoritative list of what the CDA serves.

    **Record.** This ADR. The affected names are listed in
    classic-diagnostic-adapter#553 under "Accepted deviations".

    .. rubric:: Deviation 3: Functional groups below ``functions``
       :heading-level: 3

    **Standard.** Table 8 grants the Function entity no resource collections, and
    §5.3.4 builds an entity path from the collection and the entity identifier
    (``functions/{id}``). §5.4.5 requires a custom collection to be named
    ``x-<ext>-<name>``.

    **CDA.** Functional addressing is served below
    ``/functions/functionalgroups/{group}``, with ``data``, ``modes``,
    ``operations`` and ``locks`` as resource collections of the group. The
    ``functionalgroups`` collection is not prefixed.

    **Reason.** A functional group is addressed by the services of its ECUs, so it
    needs the resource collections the standard does not give a Function. Existing
    clients use this path; moving it to a prefixed collection or onto the
    component tree would break them.

    **Client impact.** A generic SOVD client that expects ``functions/{id}`` to be a
    function without collections does not find the groups there. Clients written for
    the CDA start at ``/functions/functionalgroups``, which the ``functions``
    capability document links.

    **Record.** :need:`req~sovd-api-functional-communication`,
    :need:`req~sovd-api-lock-fg-enforcement`.

    .. rubric:: Deviation 4: Explicit ECU restart type
       :heading-level: 3

    **Standard.** ISO 17978-3:2026 Table 284 marks the general restart request's
    ``parameters`` attribute as optional. Clause 8.7 specifies a ``ResetType``
    parameter for the ECUReset mapping. Clauses 7.1 and 7.2.2 also address omitted
    optional parameters and capability descriptions, so the precise conformance
    implications depend on the capability description.

    **CDA.** ``PUT /components/{ecu}/status/restart`` requires a JSON body with a
    ``parameters`` object containing a string ``ResetType`` naming an ECU-supported
    reset service. Missing, malformed, or unsupported values are rejected with
    400 (Bad Request); no reset type is selected by default.

    **Reason.** A UDS ECUReset request requires a subfunction. The diagnostic
    description may provide multiple reset services with different effects. Hard
    reset is not necessarily supported and its effects depend on the ECU (ISO
    14229-1:2020 Table 34). Choosing it, or another service, implicitly could
    perform an action the client did not intend.

    **Client impact.** Clients must supply a supported ``ResetType`` even though
    the general restart request defines ``parameters`` as optional. An empty or
    omitted request body cannot initiate a restart.

    **Record.** :need:`arch~sovd-api-operations-handling` and this ADR.

    .. rubric:: Deviation 5: HTTP 502 for ECU restart negative responses
       :heading-level: 3

    **Standard.** ISO 17978-3:2026 Table 285 lists 409 (Conflicted) for a restart
    that cannot be performed because a precondition is not fulfilled.

    **CDA.** When the ECU responds to the restart request with a negative response,
    ``PUT /components/{ecu}/status/restart`` returns 502 (Bad Gateway) with
    ``error_code: error-response`` and the available NRC details in the error
    parameters. Other failures, including lock conflicts, are handled separately.

    **Reason.** The ECU has rejected a diagnostic request forwarded by the CDA;
    the negative response does not necessarily mean a resource conflict or an
    unsatisfied restart precondition. Returning 502 uses the same error handling as
    other ECU negative responses in the CDA and preserves the diagnostic details.

    **Client impact.** Clients must handle 502 and inspect the error parameters
    for ECU negative responses instead of relying on 409 for a refused restart.

    **Record.** :need:`arch~sovd-api-operations-handling` and this ADR.

    .. rubric:: Rationale
       :heading-level: 2

    A single register is cheaper than the alternatives. Scattering the decisions
    across requirement rationales leaves no place to answer "where does the CDA
    deviate from the standard" in one read. Treating them as open defects keeps
    re-reporting what has already been decided. Not recording them at all is how
    the 423 question reached a pull-request review a second time.

    Tying each entry to a requirement means the deviation has an owner in the
    requirements model and shows up in traceability, not only in prose.

    .. rubric:: Consequences
       :heading-level: 2

    * The conformance statement for the CDA becomes "ISO 17978-3 except ADR-008".
    * Audits against the standard compare against this list first; a departure
      listed here is not a finding.
    * Each new deviation costs one ADR edit, which is intended: the cost is the
      review.
    * Clients targeting the CDA get one document that tells them where a generic
      SOVD client would misbehave.

    .. rubric:: References
       :heading-level: 2

    * ISO 17978-3, §5.3.4, §5.4.5, §7.1, §7.2.2, §7.9.1, §7.17.1, §7.19.4, §8.7, Table 8, Table 241, Tables 284 and 285
    * ISO 14229-1:2020, Tables 33 and 34
    * classic-diagnostic-adapter#553 (conformance audit), #600 (P0 work list)
