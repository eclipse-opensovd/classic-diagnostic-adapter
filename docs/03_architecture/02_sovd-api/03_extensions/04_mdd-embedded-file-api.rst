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

MDD Embedded Files API
----------------------

.. arch:: MDD Embedded Files API
    :id: arch~sovd-api-mdd-embedded-files
    :status: draft

    .. note::
       This is a SOVD-API extension.

    **Motivation**

    When an additional private SOVD-Server is tasked with providing functionality that replaces classic offboard-tester
    functionality, additional data from the single-ecu-jobs embedded in the original ``pdx``-file can be required.

    The odx-converter offers an option to include code-files from the pdx, as well as partial contents from those files.
    This API allows the retrieval of these files.

    **Embedded Content Retrieval**

    The API to retrieve embedded files utilizes a bulk-data endpoint, as defined in :ref:`architecture_bulk_data`

    Endpoints within ``/components/{ecuName}``:

    .. list-table:: MDD embedded files endpoints
       :header-rows: 1

       * - Method
         - Path
         - Description
       * - GET
         - /bulk-data/mdd-embedded-files
         - Returns a list of items which represent the files and their metadata
       * - GET
         - /bulk-data/mdd-embedded-files/{id}
         - Returns an item, which is the data that was embedded

    The same endpoints are available under the standardized ``bulk-data`` collection as
    ``/bulk-data/mdd-embedded-files`` and ``/bulk-data/mdd-embedded-files/{id}``. Both paths serve
    identical responses; the ECU resource collection references both.

    Other methods are not allowed (e.g. data can't be modified), and will return an HTTP 405 error code.

    The endpoints are also served under the former ``/x-sovd2uds-bulk-data`` path, marked deprecated, so
    existing clients keep working.

    .. uml:: /03_architecture/02_sovd-api/03_extensions/images/mdd_embedded_files.puml

.. todo:: OpenAPI?
