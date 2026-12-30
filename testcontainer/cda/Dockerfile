# SPDX-FileCopyrightText: 2025 Copyright (c) Contributors to the Eclipse Foundation
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

ARG RUST_VERSION=1.88.0
ARG SOURCE_DATE_EPOCH
ARG SOURCE_GIT_SHA
# The tests run an optimized build with debug assertions and overflow checks
# on, locally and in CI. A dev build would raise the assertions too, but runs
# unoptimized, so timing-sensitive behavior (tester present, reconnects,
# timeouts) would differ from the release binary that ships. A plain release
# build keeps that timing but silently skips debug_assert! and wraps on
# integer overflow. This is a compromise: it still differs from the shipped
# binary in those checks, and from a dev build in timing.
ARG CHECK_RUSTFLAGS="-C debug-assertions -C overflow-checks=on"
# Where the image takes opensovd-cda from: `builder` compiles it (the default),
# `prebuilt` copies it from the build context `cda-prebuilt`, e.g. a binary CI
# compiled with the same flags outside Docker, see .github/workflows/build.yml.
ARG CDA_BINARY_SOURCE=builder

# --- Stage 1: Install cargo-chef and sccache ---
FROM rust:${RUST_VERSION}-slim-trixie AS chef
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    pkg-config \
    libssl-dev \
    perl \
    make \
    curl \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Prebuilt static binaries instead of `cargo install`, which compiles both
# tools from source on every layer cache miss (~5 min on CI runners).
# Pinned versions and checksums; update all of them together.
ARG TARGETARCH
ARG CARGO_CHEF_VERSION=0.1.78
ARG SCCACHE_VERSION=0.17.0
RUN set -eu; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
    amd64) arch=x86_64; \
    chef_sha=aca691abfbfbbe00d482e0ed2249eec3091b65e96a0ce92947fb5b254d48b16d; \
    sccache_sha=67c4a96dd237c1f518f6b36083f270f9976d516f1e57fce891755ea782e50006 ;; \
    arm64) arch=aarch64; \
    chef_sha=cd59b90fce5fa84c4189648fec33404ec5491791eebdb812df5e7fca8336408d; \
    sccache_sha=821a86343191aa1cbab74bd42f9e93c9a63bf85e4742945f40d3ae84193c1c77 ;; \
    *) echo "unsupported architecture: ${TARGETARCH:-unknown}" >&2; exit 1 ;; \
    esac; \
    chef=cargo-chef-${arch}-unknown-linux-musl; \
    sccache=sccache-v${SCCACHE_VERSION}-${arch}-unknown-linux-musl; \
    cd /tmp; \
    curl -fsSLO "https://github.com/LukeMathWalker/cargo-chef/releases/download/v${CARGO_CHEF_VERSION}/${chef}.tar.xz"; \
    curl -fsSLO "https://github.com/mozilla/sccache/releases/download/v${SCCACHE_VERSION}/${sccache}.tar.gz"; \
    echo "${chef_sha}  ${chef}.tar.xz" | sha256sum -c -; \
    echo "${sccache_sha}  ${sccache}.tar.gz" | sha256sum -c -; \
    tar -xJf "${chef}.tar.xz"; \
    tar -xzf "${sccache}.tar.gz"; \
    install -m 0755 "${chef}/cargo-chef" "${sccache}/sccache" /usr/local/cargo/bin/; \
    rm -rf /tmp/*; \
    cargo chef --version; \
    sccache --version

# --- Stage 2: Prepare the recipe (dependencies only) ---
FROM chef AS planner
WORKDIR /app

# Only copy cargo files, so the planner stage is cached unless dependencies change
COPY Cargo.toml Cargo.lock ./
COPY cda-main/Cargo.toml ./cda-main/Cargo.toml
COPY cda-interfaces/Cargo.toml ./cda-interfaces/Cargo.toml
COPY cda-core/Cargo.toml ./cda-core/Cargo.toml
COPY cda-comm-doip/Cargo.toml ./cda-comm-doip/Cargo.toml
COPY cda-comm-uds/Cargo.toml ./cda-comm-uds/Cargo.toml
COPY cda-comm-can/Cargo.toml ./cda-comm-can/Cargo.toml
COPY cda-transport-router/Cargo.toml ./cda-transport-router/Cargo.toml
COPY cda-database/Cargo.toml ./cda-database/Cargo.toml
COPY cda-plugin-lock-priority/Cargo.toml ./cda-plugin-lock-priority/Cargo.toml
COPY cda-plugin-security/Cargo.toml ./cda-plugin-security/Cargo.toml
COPY cda-plugin-runtime-update/Cargo.toml ./cda-plugin-runtime-update/Cargo.toml
COPY cda-plugin-communication-management/Cargo.toml ./cda-plugin-communication-management/Cargo.toml
COPY cda-plugin-topology/Cargo.toml ./cda-plugin-topology/Cargo.toml
COPY cda-plugin-vehicle-topology/Cargo.toml ./cda-plugin-vehicle-topology/Cargo.toml
COPY cda-sovd/Cargo.toml ./cda-sovd/Cargo.toml
COPY cda-tracing/Cargo.toml ./cda-tracing/Cargo.toml
COPY cda-sovd-interfaces/Cargo.toml ./cda-sovd-interfaces/Cargo.toml
COPY cda-health/Cargo.toml ./cda-health/Cargo.toml
COPY cda-extra/Cargo.toml ./cda-extra/Cargo.toml
COPY cda-storage/Cargo.toml ./cda-storage/Cargo.toml
COPY cda-openapi-gen/Cargo.toml ./cda-openapi-gen/Cargo.toml
COPY integration-tests/Cargo.toml ./integration-tests/Cargo.toml
COPY cda-build/Cargo.toml ./cda-build/Cargo.toml
COPY opensovd-axum-extra/Cargo.toml ./opensovd-axum-extra/Cargo.toml
COPY override-macros/Cargo.toml ./override-macros/Cargo.toml

# Generate the recipe.json which describes dependencies
RUN cargo chef prepare --recipe-path recipe.json

# --- Stage 3: Cook dependencies ---
FROM chef AS cacher
WORKDIR /app
COPY --from=planner /app/recipe.json recipe.json

ARG BUILD_PROFILE=release
ARG RUSTFLAGS=
ARG CHECK_RUSTFLAGS

# Use BuildKit cache mounts for Cargo registry, Git, and sccache
# This significantly speeds up subsequent builds by reusing downloaded crates and compiled artifacts.
# BuildKit does not export cache mounts with the image layer cache; CI persists
# them separately, see .github/workflows/publish-images.yml. SCCACHE_CACHE_SIZE
# bounds the sccache directory, so that it fits into the CI cache.
ARG SCCACHE_CACHE_SIZE=10G
ENV RUSTC_WRAPPER=sccache \
    SCCACHE_DIR=/sccache \
    SCCACHE_CACHE_SIZE=${SCCACHE_CACHE_SIZE}
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=$SCCACHE_DIR,sharing=locked \
    export RUSTFLAGS="$CHECK_RUSTFLAGS $RUSTFLAGS"; \
    if [ "$BUILD_PROFILE" = "dev" ]; then \
    cargo chef cook --profile dev --recipe-path recipe.json; \
    else \
    cargo chef cook --release --recipe-path recipe.json; \
    fi && \
    sccache --stop-server

# --- Stage 4: Build the application ---
FROM chef AS builder
ARG SOURCE_DATE_EPOCH
ARG SOURCE_GIT_SHA
ARG BUILD_PROFILE=release
ARG RUSTFLAGS=
ARG CHECK_RUSTFLAGS
# Optional extra cargo features for the opensovd-cda binary, e.g.
# "can-socketcand" to compile in the socketcand-backed CAN transport used by
# the CAN integration tests.
ARG CDA_FEATURES=""
ARG SCCACHE_CACHE_SIZE=10G

WORKDIR /app
# Copy pre-built dependencies from the cacher stage
COPY --from=cacher /app/target target
COPY --from=cacher /usr/local/cargo /usr/local/cargo

COPY Cargo.toml Cargo.lock ./
COPY cda-main ./cda-main
COPY cda-interfaces ./cda-interfaces
COPY cda-core ./cda-core
COPY cda-comm-doip ./cda-comm-doip
COPY cda-comm-uds ./cda-comm-uds
COPY cda-comm-can ./cda-comm-can
COPY cda-transport-router ./cda-transport-router
COPY cda-database ./cda-database
COPY cda-plugin-lock-priority ./cda-plugin-lock-priority
COPY cda-plugin-security ./cda-plugin-security
COPY cda-plugin-runtime-update ./cda-plugin-runtime-update
COPY cda-plugin-communication-management ./cda-plugin-communication-management
COPY cda-plugin-topology ./cda-plugin-topology
COPY cda-plugin-vehicle-topology ./cda-plugin-vehicle-topology
COPY cda-sovd ./cda-sovd
COPY cda-tracing ./cda-tracing
COPY cda-sovd-interfaces ./cda-sovd-interfaces
COPY cda-health ./cda-health/
COPY cda-extra ./cda-extra
COPY cda-storage ./cda-storage
COPY cda-openapi-gen ./cda-openapi-gen
COPY integration-tests ./integration-tests
COPY cda-build ./cda-build
COPY opensovd-axum-extra ./opensovd-axum-extra
COPY override-macros ./override-macros

ENV RUSTC_WRAPPER=sccache \
    SCCACHE_DIR=/sccache \
    SCCACHE_CACHE_SIZE=${SCCACHE_CACHE_SIZE}

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=$SCCACHE_DIR,sharing=locked \
    export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} && \
    export SOURCE_GIT_SHA=${SOURCE_GIT_SHA} && \
    export RUSTFLAGS="$CHECK_RUSTFLAGS $RUSTFLAGS"; \
    if [ "$BUILD_PROFILE" = "dev" ]; then \
    cargo build --profile dev --bin opensovd-cda ${CDA_FEATURES:+--features "$CDA_FEATURES"} && \
    cp target/debug/opensovd-cda /tmp/opensovd-cda; \
    else \
    cargo build --release --bin opensovd-cda ${CDA_FEATURES:+--features "$CDA_FEATURES"} && \
    cp target/release/opensovd-cda /tmp/opensovd-cda; \
    fi && \
    sccache --stop-server

# --- Stage 4b: A binary compiled outside Docker ---
# Empty here; the build context `cda-prebuilt`, which holds the binary,
# replaces this stage.
FROM scratch AS cda-prebuilt

FROM scratch AS prebuilt
COPY --from=cda-prebuilt opensovd-cda /tmp/opensovd-cda

FROM ${CDA_BINARY_SOURCE} AS cda-binary

# --- Stage 5: Runtime base with dependencies ---
FROM debian:trixie-slim AS runtime-base
RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    curl \
    jq \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# --- Stage 6: Runtime stage ---
FROM runtime-base
WORKDIR /app

# Copy the binary from /tmp
COPY --from=cda-binary /tmp/opensovd-cda /app/opensovd-cda
RUN mkdir -p /app/odx /app/coverage

COPY --chmod=755 testcontainer/cda/entrypoint.sh /app/entrypoint.sh

# `/health/ready` answers 204 once loading has finished, 503 while starting.
HEALTHCHECK --interval=1s --timeout=5s --start-period=30s --retries=30 \
    CMD curl -fsS http://localhost:20002/health/ready || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
