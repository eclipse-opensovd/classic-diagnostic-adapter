<!--
SPDX-FileCopyrightText: 2026 Copyright (c) Contributors to the Eclipse Foundation

See the NOTICE file(s) distributed with this work for additional
information regarding copyright ownership.

This program and the accompanying materials are made available under the
terms of the Apache License Version 2.0 which is available at
https://www.apache.org/licenses/LICENSE-2.0

SPDX-License-Identifier: Apache-2.0
-->

# 🚗 Classic Diagnostic Adapter 🏥

[![Nightly workflow status](https://github.com/eclipse-opensovd/classic-diagnostic-adapter/actions/workflows/nightly.yml/badge.svg?event=schedule)](https://github.com/eclipse-opensovd/classic-diagnostic-adapter/actions/workflows/nightly.yml)

This repository will contain the Classic Diagnostic Adapter of the Eclipse OpenSOVD project and its documentation.

In the SOVD (Service-Oriented Vehicle Diagnostics) context, a Classic Diagnostic Adapter serves as a
compatibility bridge between traditional (legacy) diagnostic interfaces and the modern SOVD-based
diagnostic architecture used in next-generation vehicles.

It facilitates the communication to the actual ECUs, by translating the SOVD calls with the
diagnostic description of the ECU to its UDS via DoIP counterpart.

It handles the communication to the ECUs, by using the communication parameters from the diagnostic description.

## goals

- 🚀 high performance (asynchronous I/O)
- 🤏 low memory and disk-space consumption
- 🛡️ safe & secure
- ⚡ fast startup
- 🧩 modularity / reusability

## introduction

### usage

1. Obtain one or more `.mdd` files (see prerequisites below).
2. Start the CDA, pointing it at your databases directory and DoIP interface:

   ```shell
   cargo run --release -- --databases-dir ./databases --tester-address <YOUR_IP>
   ```

3. Wait a few seconds for DoIP discovery, then confirm the CDA found your ECUs:

   ```shell
   curl http://localhost:20002/vehicle/v15/components | jq
   ```

4. Browse the full API interactively at **<http://localhost:20002/swagger-ui>**.

### prerequisites

To run the CDA you will need at least one `MDD` file. Check out [eclipse-opensovd/odx-converter](https://github.com/eclipse-opensovd/odx-converter) on how to get started with creating `MDD`(s) from ODX.

Once you have the `MDD`(s) you can update the config in `opensovd-cda.toml` to point `database.dir` to the directory containing the files.
Alternatively you can pass the config via arg `--databases-dir MY_PATH`.

### running

Ensure that the config (`opensovd-cda.toml`) fits your setup:

- tester_address is set to the IP of your DoIP interface.
- database.dir points to a valid path containing one or more `.mdd` files.

Run the cda via `cargo run --release` or after building from the target directory `./opensovd-cda`

To see the available command line options run `./opensovd-cda -h`

#### protocol selection

Use `--protocol-name` to select the DoIP protocol variant used for com-param lookups in the diagnostic database (matched case-insensitively):

| Flag | Protocol | When to use |
|------|----------|-------------|
| `--protocol-name UDS_Ethernet_DoIP_DOBT` *(default)* | DoIP-DOBT | CDA runs inside the vehicle (e.g. on a gateway ECU) |
| `--protocol-name UDS_Ethernet_DoIP` | DoIP | CDA runs outside the vehicle (laptop, test bench) |

```shell
# Offboard
cargo run --release -- --databases-dir ./databases --tester-address <YOUR_IP> --protocol-name UDS_Ethernet_DoIP
```

## ODX to SOVD path mapping

The CDA translates ODX diagnostic descriptions into SOVD REST resources. The
mapping is driven by two rules: the `DiagLayerContainer` short name determines
the component path, and the `DiagService` / `DiagComm` short name — with its
type-specific affix stripped — determines the resource id within that component.

### Component paths

Each `.mdd` file represents one ECU. The `DiagLayerContainer` short name is
lowercased to form the component path segment:

| ODX `DiagLayerContainer` short name | SOVD path |
|--------------------------------------|-----------|
| `FLXC1000` | `/vehicle/v15/components/flxc1000` |
| `FSNR2000` | `/vehicle/v15/components/fsnr2000` |

Every component path exposes a fixed set of sub-resources (data, operations,
configurations, faults, modes, locks).

### Data resources — SID `0x22` / `0x2E`

ODX `DiagService` entries whose request SID is `0x22` (ReadDataByIdentifier)
are exposed under `/data`. The `_Read`, `_Write`, and `_Dump` suffixes are
stripped from the `DiagComm` short name to produce the resource id:

| ODX `DiagComm` short name | UDS SID | SOVD path |
|---------------------------|---------|-----------|
| `VINDataIdentifier_Read` | `0x22` | `.../data/VINDataIdentifier` |
| `FluxCapacitorPowerConsumption_Read` | `0x22` | `.../data/FluxCapacitorPowerConsumption` |

If a matching `_Write` service (SID `0x2E`) exists for the same base name, the
same SOVD id is accessible via `PUT`.

### Operations — SID `0x31`

ODX `RoutineControl` services (SID `0x31`) are exposed under `/operations`. The
`_Start`, `_Stop`, and `_RequestResults` suffixes are stripped. All sub-function
variants of the same routine collapse to a single SOVD operation id:

| ODX `DiagComm` short name | UDS SID + sub-function | SOVD path |
|---------------------------|------------------------|-----------|
| `SelfTest_Start` | `0x31 0x01` | `.../operations/SelfTest` |
| `CalibrateSensors_Start` | `0x31 0x01` | `.../operations/CalibrateSensors` |
| `CalibrateSensors_Stop` | `0x31 0x02` | `.../operations/CalibrateSensors` |
| `CalibrateSensors_RequestResults` | `0x31 0x03` | `.../operations/CalibrateSensors` |

When `_Stop` or `_RequestResults` services are present, the operation response
includes `has_stop` / `has_request_results` flags accordingly.

### Configurations — SID `0x22` / `0x2E`, varcoding functional class

Services that belong to the `varcoding` functional class are exposed under
`/configurations` instead of `/data`. Read and write services for the same base
name are grouped into a single configuration resource:

| ODX `DiagComm` short name | Functional class | SOVD path |
|---------------------------|-----------------|-----------|
| `ActiveDiagnosticSessionDataIdentifier_Read` | `varcoding` | `.../configurations/ActiveDiagnosticSessionDataIdentifier` |
| `ActiveDiagnosticSessionDataIdentifier_Write` | `varcoding` | `.../configurations/ActiveDiagnosticSessionDataIdentifier` |

### Functional groups — `/functions/{id}`

ODX `FunctionalGroup` layers are exposed under `/functions`. Only groups whose
short name ends with (suffix position, default) or starts with (prefix position)
the configured protocol name are included. The matching name is lowercased:

| ODX functional group short name | Protocol config | SOVD path |
|---------------------------------|-----------------|-----------|
| `FGL_UDS_Ethernet_DoIP_DOBT` | `UDS_Ethernet_DoIP_DOBT` | `/vehicle/v15/functions/fgl_uds_ethernet_doip_dobt` |
| `FGL_UDS_Ethernet_DoIP` | `UDS_Ethernet_DoIP` | `/vehicle/v15/functions/fgl_uds_ethernet_doip` |

### Affix stripping

The default affixes stripped from `DiagService` short names are:

| Category | Stripped suffixes |
|----------|------------------|
| Data / Configurations (SID `0x22`, `0x2E`) | `_Read`, `_Write`, `_Dump` (and `_Func` variants) |
| Operations (SID `0x31`) | `_Start`, `_Stop`, `_RequestResults` (and `_Func` variants) |
| DTC setting (SID `0x85`) | `DTC_Setting_Mode_` prefix |

Matching is case-insensitive. Compound affixes (e.g. `_Read_Dump`) take
precedence over their base forms (`_Dump`) because order matters — compound
forms must appear first in the list.

The affix position (prefix or suffix), the list of affixes, and the
`varcoding` functional class name are all configurable via
`DatabaseNamingConvention` in `opensovd-cda.toml`.

### End-to-end example

Reading the VIN from ECU `FLXC1000`:

```plain
# SOVD request
GET /vehicle/v15/components/flxc1000/data/VINDataIdentifier

# CDA looks up DiagService whose DiagComm short name matches "VINDataIdentifier_Read"
# and whose request SID is 0x22 (ReadDataByIdentifier), DID = 0xF190

# UDS bytes sent over DoIP
[0x22, 0xF1, 0x90]

# Positive response received (example)
[0x62, 0xF1, 0x90, 0x57, 0x30, 0x42, 0x41, 0x58, 0x58, 0x58, 0x58, 0x58, 0x58, ...]
#  ^    ^     ^     ^--- VIN data bytes, decoded using the ODX DOP
#  |    +-----+--- echoed DID
#  +--- response SID (0x22 + 0x40)

# JSON response returned to the SOVD client
{
  "data": {
    "VINDataIdentifier": "W0BAXXXXXXX..."
  }
}
```

Note: `VINDataIdentifier` is the SOVD resource id derived from the parameter name in the ODXs
`VINDataIdentifier_Read` service. The parameter name and DiagComm name are identical in this case,
but they may differ in general.

The same pattern applies for write (`PUT`), operations (`POST .../executions`),
and configurations.

## building

### prerequisites for building & sdk

We recommend using [rustup](https://rustup.rs/) for this.
The minimum required version of the toolchain is [Rust 1.88.0](https://blog.rust-lang.org/2025/06/26/Rust-1.88.0/).

With `rustup` and [uv](https://docs.astral.sh/uv/) installed, set up the pinned Rust toolchains and development tools:

```shell
make setup-devenv
```

The setup target does not install platform-specific system packages. Check required and optional system tools separately with:

```shell
make doctor
```

### build the executable

```shell
cargo build --release
```

### Bazel

Install [Bazelisk](https://github.com/bazelbuild/bazelisk), which uses the Bazel
version pinned in `.bazelversion`. Python 3.11 or newer is also required for the
mbedTLS revision consistency check.

Run the same Bazel checks as CI from the repository root:

```shell
python3 bazel/check_mbedtls_revision.py
bazel build //:cda_mbedtls
bazel build //:opensovd-cda
```

Applications embedding CDA should depend on its stable root targets rather
than package-internal targets. The public API includes `//:cda_lib`,
`//:interfaces`, all `//:plugin_*` targets, `//:vendor_override_macros`, and
the supporting `//:core`, `//:database`, `//:sovd`, and `//:storage` targets.
The `//:dep_*` targets expose the exact third-party Rust crates used by public
plugin signatures and generated vendor-override code.
`//:requirements_docs` exposes the requirement sources (`docs/02_requirements`)
and the Sphinx configuration (`docs/conf.py`), so that a consuming workspace can
build the CDA requirements for its own documentation.

CDA does not commit Bazel lockfiles for `cda_crates`, `can_crates`, or
`systemd_crates`. `MODULE.bazel.lock` is ignored, and those crate universes are
resolved by `rules_rust` on every fresh fetch: `cda_crates` from `Cargo.lock`,
`can_crates` and `systemd_crates` from their specs in `MODULE.bazel`, so transitive
crates take the newest versions those specs allow (Tokio is shared with
`cda_crates`). The separate `systemd_crates` universe provides `sd-notify` for the
Linux-only `systemd-notify` feature without requiring the CAN crates.
This needs network access and makes the first fetch slower.
The root workspace and external-consumer example use `rules_rust` 0.71.3.

#### Consuming CDA from another Bazel module

`rules_rust` 0.71.1 and later reject a crate universe without a lockfile in a
non-root module, so CDA and `mbedtls-rs` cannot be used with `bazel_dep`.
Fetch both as source archives with `use_repo_rule(http_archive)` instead. Their
`MODULE.bazel` files are then not evaluated, so the consuming module declares
the repositories that CDA's BUILD files refer to under the same names:
`cda_crates`, `can_crates`, `systemd_crates`, `cda_ed25519_dalek`, `rules_rust`, `rules_cc`,
`platforms` and `bazel_skylib`. Copy the crate-universe tags (annotations,
specs, platform triples) from CDA's `MODULE.bazel` and keep them in sync when
bumping CDA:

```starlark
http_archive = use_repo_rule("@bazel_tools//tools/build_defs/repo:http.bzl", "http_archive")

http_archive(
    name = "classic-diagnostic-adapter",
    integrity = "sha256-...",
    strip_prefix = "classic-diagnostic-adapter-<commit>",
    urls = ["https://github.com/eclipse-opensovd/classic-diagnostic-adapter/archive/<commit>.tar.gz"],
)

# Same commit as the mbedtls-rs http_archive in CDA's MODULE.bazel.
http_archive(
    name = "mbedtls-rs",
    integrity = "sha256-...",
    strip_prefix = "mbedtls-rs-<commit>",
    urls = ["https://github.com/eclipse-opensovd/mbedtls-rs/archive/<commit>.tar.gz"],
)

# A module extension file of the consumer that re-exports
# @rules_rust//crate_universe:extensions.bzl%crate, one per crate universe.
cda_crates = use_extension("//bazel:cda_crate_extension.bzl", "crate")
cda_crates.render_config(platforms_template = "@classic-diagnostic-adapter//bazel:{triple}")
cda_crates.from_cargo(
    name = "cda_crates",
    cargo_lockfile = "@classic-diagnostic-adapter//:Cargo.lock",
    manifests = ["@classic-diagnostic-adapter//:Cargo.toml"],
    skip_cargo_lockfile_overwrite = True,
)
use_repo(cda_crates, "cda_crates", cda_ed25519_dalek = "cda_crates__ed25519-dalek-3.0.0")
```

`can_crates` and `systemd_crates` follow the same pattern with `from_specs`.
The consuming module may also pass its own `lockfile` to each crate universe,
since it is the root.
See [eclipse-score/diagnostics](https://github.com/eclipse-score/diagnostics)
for a complete consumer, and `bazel/vendor-consumer-test/MODULE.bazel` for the
consumer that CI builds.

`bazel/vendor-consumer-test` is a separate Bzlmod workspace that builds a
custom CDA main with custom security, communication, runtime-update plugins,
custom routes, and a vendor override. It validates the supported external
consumption contract without relying on this repository's `.bazelrc` or
package visibility.

Consuming workspaces that enable Bazel stamping must configure their root
workspace to provide `STABLE_BUILD_DATE` and `STABLE_GIT_COMMIT_HASH`. CDA's
`.bazelrc` and workspace-status command do not propagate through Bzlmod
dependencies. For example, the consumer's `.bazelrc` can contain:

```text
build --stamp
build --workspace_status_command=./path/to/workspace_status
```

The configured command must print both values in Bazel workspace-status
format:

```text
STABLE_BUILD_DATE 2026-10-12T10:30:00Z
STABLE_GIT_COMMIT_HASH abc1234
```

See `bazel/workspace_status.py` for the implementation used by this repository.
Consumers that do not enable stamping do not need to provide these values.

Consuming workspaces fetch `mbedtls-rs` as a source archive at the commit used
in CDA's `MODULE.bazel`. The mbedTLS target receives its Rust dependencies from
CDA's crate universe, so mbedTLS does not expose a second crate universe to
consumers, and its own `mbedtls_crates` hub does not have to be declared.

### Windows

Prerequisite:

- Build Toolchain for Windows
- OpenSSL (if targeting the OpenSSL build)
   `winget install openssl`

#### Setup Env

```pwsh
$env:CMAKE_GENERATOR="Ninja"
$env:OPENSSL_DIR="C:\Program Files\OpenSSL-Win64"
$env:OPENSSL_LIB_DIR="C:\Program Files\OpenSSL-Win64\lib\VC\x64\MD"
$env:OPENSSL_INCLUDE_DIR="C:\Program Files\OpenSSL-Win64\include"
```

## developing

### Pull request review labels

When a reviewer requests changes, the `changes requested` label is added. Adding the `needs review` label automatically removes it, regardless of who adds the label.
After addressing the feedback, the author can add `needs review` to request another review.

### pre commit

Check staged files:

```shell
uv run --group tools prek run
```

Check all files:

```shell
uv run --group tools prek run --all-files
```

Install this command as documented here: <https://git-scm.com/book/en/v2/Customizing-Git-Git-Hooks>

### codestyle

see [codestyle](CODESTYLE.md)

### linting

To run clippy with the same settings as the CI/CD pipeline (nightly toolchain, all targets and features, warnings as errors):

```shell
cargo +nightly-2025-07-14 clippy --all-targets --all-features -- -D warnings
```

Or using the `cargo lint` alias (stable toolchain, otherwise identical flags):

```shell
cargo lint
```

### testing

#### unit tests

Unittests are placed in the relevant module as usual in rust:

```rust
...
#[cfg(test)]
mod test {
    ...
}
```

Run unit tests with:

```shell
cargo test --locked --lib
```

#### integration tests

Integration tests are located in the `integration-tests/` directory and test the complete CDA system end-to-end, including:

- SOVD API endpoints
- ECU communication via DoIP
- Session management and locking

The tests start their containers themselves with [testcontainers](https://docs.rs/testcontainers);
only Docker is required. Each test environment has a Docker network of its own with an
ECU simulator, a CDA and, for CAN, a socketcand daemon, so tests are isolated from each other
and run in parallel:

1. The images are built once per test process, or taken from the `*_TEST_IMAGE` variables below
2. Tests lease an environment from a pool per transport; the ECU simulator is reset and a fresh
   CDA container is started for every lease. An environment whose ECU simulator a test stopped,
   or whose test panicked, is discarded instead of reused
3. Container output is buffered and shown only for failing tests (or with `-- --nocapture`)
4. A [Ryuk](https://github.com/testcontainers/moby-ryuk) container removes the containers and
   networks of a test process about a second after it ends, however it ends; Ctrl+C prints the
   buffered output and exits right away

The tests do not use `testcontainer/docker-compose.yml`; to run the CDA by hand with it, run
`make generate-test-config` first, see [first steps](testcontainer/first_steps.md).

##### running integration tests

```shell
cargo test --locked --features integration-tests
```

The CAN and mixed suites need the `can-integration-tests` feature and the `vcan` kernel module
on the Docker host (`sudo modprobe vcan`); every socketcand container creates its own `vcan0`.
Docker Desktop for macOS does not provide `vcan`, so these suites only run on Linux hosts.

```shell
CDA_INTEGRATION_TEST_USE_CAN=true cargo test --locked -p integration-tests \
  --features can-integration-tests --test integration_tests
```

##### environment variables

- **`CDA_INTEGRATION_TEST_USE_CAN`**, **`CDA_INTEGRATION_TEST_USE_MIXED`** (default: `false`)
  Run the suites over CAN only, or over DoIP and CAN at the same time.
- **`CDA_INTEGRATION_TEST_COVERAGE`** (default: `false`)
  Run a coverage-instrumented CDA (`-C instrument-coverage`; a prebuilt CDA image has to be built
  that way). The profile of every CDA container and the instrumented binary are copied to
  `target/coverage/` (`*.profraw`, `opensovd-cda`).
- **`CDA_TEST_IMAGE_NAME`**/**`_TAG`**, **`ECU_SIM_TEST_IMAGE_NAME`**/**`_TAG`**,
  **`SOCKETCAND_TEST_IMAGE_NAME`**/**`_TAG`** (default: unset)
  Prebuilt images to use instead of building them, e.g. in CI. Name and tag are set together.
- **`CDA_TEST_POOL_SIZE`** (default: `4`)
  Number of environments per transport. An environment needs about 1 GB of memory.
- **`TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE`** (default: `/var/run/docker.sock`)
  The Docker socket Ryuk is given, as seen from the Docker host, e.g. for rootless Docker.
- **`TESTCONTAINERS_RYUK_CONTAINER_PRIVILEGED`**, **`TESTCONTAINERS_RYUK_DISABLED`** (default: `false`)
  Run Ryuk privileged (e.g. with SELinux), or not at all where it cannot run; then containers
  are left behind when the test process does not end normally.

##### test structure

A test leases an environment by awaiting `TestEnv::builder()`, with the transport chosen by the
environment variables above. A test does not have to undo its changes; the next lease restores
the defaults:

```rust
#[tokio::test]
async fn test_ecu_session_switching() {
    if skip_unless(Transport::uses_doip, "needs DoIP") {
        return;
    }
    let mut env = TestEnv::builder().await.unwrap();
    // env.replace_cda(&config), env.stop_ecu_sim(), env.start_ecu_sim(), env.reset()
    // change the environment; env.auth_header() authorizes requests.

    // Record the requests an ECU receives, e.g. the UDS frames a call sends
    let recorder = env.record("FLXC1000").await.unwrap();
    // ...
    let frames = recorder.stop().await.unwrap();
}

#[tokio::test]
async fn test_on_demand_startup_is_silent() {
    // Record from before the CDA starts, with on-demand communication
    let mut env = TestEnv::builder()
        .with_cda_communication_settings(on_demand_communication())
        .with_recording_for_ecu("FLXC1000")
        .await
        .unwrap();
    let frames = env.recorder("FLXC1000").stop().await.unwrap();
}
```

`TestEnv::builder().with_read_only_rootfs()` runs the CDA on a read-only root filesystem, as on a
read-only partition. Such a CDA runs without a configuration (built-in defaults and the test
databases), so it cannot be combined with communication settings or `replace_cda`.

### generate module dependency graph for workspace

With the help of [cargo-depgraph](https://github.com/jplatte/cargo-depgraph) a simple diagram showing
the relations between the workspace crates can be generated. To create a png from the output of
cargo-depgraph, [Graphviz](https://graphviz.org/) is required.

```shell
cargo depgraph --target-deps --dedup-transitive-deps --workspace-only | dot -Tpng > depgraph.png
```

### build with tokio-tracing for tokio-console

To analyze the runtime during execution you can build and run the cda with
[tokio-console](https://github.com/tokio-rs/console) support.

#### install tokio-console

```shell
cargo install --locked tokio-console
```

You need to enable tokio-experimental in the rustflags.

```shell
RUSTFLAGS="--cfg tokio_unstable" cargo run --release --features tokio-tracing
```

If you don't want to specify the env all the time, you can add this to your `.cargo/config.toml`

```toml
[build]
rustflags = ["--cfg", "tokio_unstable"]
```

In a second terminal window start `tokio-console` and it should automatically connect.

### architecture

see [overview](https://eclipse-opensovd.github.io/classic-diagnostic-adapter/03_architecture/index.html)
