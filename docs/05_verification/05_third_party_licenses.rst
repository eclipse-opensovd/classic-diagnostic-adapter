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

****************************
Third Party License Checks
****************************

Test dependencies
=================

The ``integration-tests`` workspace crate is only used for testing and is never distributed. Its
third party dependencies are therefore excluded from the Eclipse Dash license check
(``exclude-workspace-members`` in ``.github/workflows/dependency-licenses.yml``).

The `Eclipse Project Handbook (Test and Build Dependencies)
<https://www.eclipse.org/projects/handbook/#ip-third-party>`_ treats test dependencies that are not
distributed as non-distribution content that does not need to be vetted, but requires the project
documentation to list them, how they are obtained and their licenses.

How they are obtained
---------------------

All test dependencies are Rust crates from `crates.io <https://crates.io>`_. Cargo downloads them
automatically when the integration tests are built (``cargo test --features integration-tests``),
pinned to the versions in ``Cargo.lock``. They are not part of the CDA binary or container images.
``[dev-dependencies]`` and ``[build-dependencies]`` of all crates are not distributed either and are
not part of the license check.

List of dependencies
--------------------

Crates that are only pulled in by ``integration-tests`` (and not by any distributed crate), with the
license declared on crates.io. To regenerate the list, run the license check script from
``eclipse-opensovd/cicd-workflows`` with and without ``EXCLUDE_WORKSPACE_MEMBERS=integration-tests``
and compare the generated ``DEPS.txt`` files.

.. list-table::
   :header-rows: 1
   :widths: 40 20 40

   * - Crate
     - Version
     - License
   * - ``astral-tokio-tar``
     - 0.6.4
     - MIT OR Apache-2.0
   * - ``async-stream``
     - 0.3.6
     - MIT
   * - ``async-stream-impl``
     - 0.3.6
     - MIT
   * - ``bollard``
     - 0.21.1
     - Apache-2.0
   * - ``bollard-buildkit-proto``
     - 0.8.1
     - Apache-2.0
   * - ``bollard-stubs``
     - 1.53.1-rc.29.3.1
     - Apache-2.0
   * - ``chacha20``
     - 0.10.2
     - MIT OR Apache-2.0
   * - ``const_format``
     - 0.2.37
     - Zlib
   * - ``const_format_proc_macros``
     - 0.2.37
     - Zlib
   * - ``darling``
     - 0.24.1
     - MIT
   * - ``darling_core``
     - 0.24.1
     - MIT
   * - ``darling_macro``
     - 0.24.1
     - MIT
   * - ``docker_credential``
     - 1.4.0
     - MIT OR Apache-2.0
   * - ``etcetera``
     - 0.11.0
     - MIT OR Apache-2.0
   * - ``ferroid``
     - 2.0.0
     - MIT OR Apache-2.0
   * - ``getrandom``
     - 0.2.17
     - MIT OR Apache-2.0
   * - ``home``
     - 0.5.12
     - MIT OR Apache-2.0
   * - ``hyperlocal``
     - 0.9.1
     - MIT
   * - ``hyper-rustls``
     - 0.27.10
     - Apache-2.0 OR ISC OR MIT
   * - ``hyper-tls``
     - 0.6.0
     - MIT/Apache-2.0
   * - ``konst``
     - 0.2.20
     - Zlib
   * - ``konst_macro_rules``
     - 0.2.19
     - Zlib
   * - ``linux-raw-sys``
     - 0.12.1
     - Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT
   * - ``native-tls``
     - 0.2.18
     - MIT OR Apache-2.0
   * - ``num``
     - 0.4.3
     - MIT OR Apache-2.0
   * - ``num-complex``
     - 0.4.6
     - MIT OR Apache-2.0
   * - ``num-iter``
     - 0.1.46
     - MIT OR Apache-2.0
   * - ``num-rational``
     - 0.4.2
     - MIT OR Apache-2.0
   * - ``openssl-probe``
     - 0.2.1
     - MIT OR Apache-2.0
   * - ``parse-display``
     - 0.11.0
     - MIT OR Apache-2.0
   * - ``parse-display-derive``
     - 0.11.0
     - MIT OR Apache-2.0
   * - ``portable-atomic``
     - 1.15.0
     - Apache-2.0 OR MIT
   * - ``rand``
     - 0.10.3
     - MIT OR Apache-2.0
   * - ``reqwest``
     - 0.12.28
     - MIT OR Apache-2.0
   * - ``ring``
     - 0.17.14
     - Apache-2.0 AND ISC
   * - ``rustc-hash``
     - 2.1.3
     - Apache-2.0 OR MIT
   * - ``rustix``
     - 1.1.5
     - Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT
   * - ``rustls``
     - 0.23.46
     - Apache-2.0 OR ISC OR MIT
   * - ``rustls-native-certs``
     - 0.8.4
     - Apache-2.0 OR ISC OR MIT
   * - ``rustls-pki-types``
     - 1.15.1
     - MIT OR Apache-2.0
   * - ``rustls-webpki``
     - 0.103.16
     - ISC
   * - ``serde_repr``
     - 0.1.21
     - MIT OR Apache-2.0
   * - ``serde_with``
     - 3.24.0
     - MIT OR Apache-2.0
   * - ``serde_with_macros``
     - 3.24.0
     - MIT OR Apache-2.0
   * - ``structmeta``
     - 0.3.0
     - MIT OR Apache-2.0
   * - ``structmeta-derive``
     - 0.3.0
     - MIT OR Apache-2.0
   * - ``tempfile``
     - 3.27.0
     - MIT OR Apache-2.0
   * - ``testcontainers``
     - 0.28.0
     - MIT OR Apache-2.0
   * - ``tokio-native-tls``
     - 0.3.1
     - MIT
   * - ``tokio-rustls``
     - 0.26.6
     - MIT OR Apache-2.0
   * - ``unicode-xid``
     - 0.2.6
     - MIT OR Apache-2.0
   * - ``untrusted``
     - 0.9.0
     - ISC
   * - ``urlencoding``
     - 2.1.3
     - MIT
   * - ``xattr``
     - 1.6.1
     - MIT OR Apache-2.0

Requesting license reviews
==========================

The CI license check (``.github/workflows/dependency-licenses.yml``) never creates review requests.
When it reports dependencies of distributed crates that could not be vetted, a committer submits
them to the Eclipse IP team (`IPLab <https://gitlab.eclipse.org/eclipsefdn/emo-team/iplab>`_) by
running the check locally with a personal Eclipse GitLab token. This keeps the token out of GitHub
and avoids requests for dependencies that only exist in unmerged pull requests. No request is
created if one already exists for the same dependency version.

Getting the token
-----------------

#. Be a committer on at least one Eclipse project (required for review requests).
#. Sign in at `gitlab.eclipse.org <https://gitlab.eclipse.org>`_ with the Eclipse Foundation account.
#. Open `Edit profile -> Access tokens
   <https://gitlab.eclipse.org/-/user_settings/personal_access_tokens>`_ and add a personal access
   token with the scope ``api`` and a short expiry date.
#. Keep the token private, do not store it in repository or organization secrets.

Requesting the reviews
----------------------

Requires Rust, ``jq``, Java and ``curl`` or ``wget``. Run from the repository root on an up-to-date
``main``:

.. code-block:: sh

   git clone https://github.com/eclipse-opensovd/cicd-workflows.git /tmp/cicd-workflows
   read -rs DASH_TOKEN && export DASH_TOKEN
   EXCLUDE_WORKSPACE_MEMBERS="integration-tests" PROJECT="automotive.opensovd" \
     /tmp/cicd-workflows/dash-license-check-action/check-3rd-party-licenses.sh

The tool prints a link to the IPLab issue for each dependency. The CI check passes once the IP team
has approved them. See also the `cicd-workflows documentation
<https://github.com/eclipse-opensovd/cicd-workflows#requesting-reviews-for-unvetted-dependencies>`_.
