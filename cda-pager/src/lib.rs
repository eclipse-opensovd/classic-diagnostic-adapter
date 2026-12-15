/*
 * SPDX-FileCopyrightText: 2026 Copyright (c) Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License Version 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//! Userfaultfd based demand pager for MDD files.
//!
//! A single, process-wide `PagerHub` lazily faults in file pages on
//! demand and evicts cold pages once a global resident-page budget is
//! exceeded, regardless of which MDD file the pages belong to. Which page is
//! evicted is decided by a pluggable [`ReplacementPolicy`].
//!
//! Use [`init`] once at startup and [`open_file`] to obtain a byte view of a
//! file that is paged by the hub. When the pager is not enabled, [`open_file`]
//! returns `Ok(None)` and callers are expected to fall back to `mmap`.

mod byte_size;
mod config;
mod error;
#[cfg(target_os = "linux")]
mod hub;
pub mod replacement;

pub use byte_size::ByteSize;
pub use config::PagerConfig;
pub use error::PagerError;
#[cfg(target_os = "linux")]
pub use hub::{PagedRegionHandle, PagerHub, PagerStats};
pub use replacement::EvictionKind;

#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
pub use unsupported::PagedRegionHandle;

#[cfg(target_os = "linux")]
mod global {
    use std::sync::{Arc, OnceLock};

    use crate::{PagedRegionHandle, PagerConfig, PagerError, PagerHub};

    static HUB: OnceLock<(PagerConfig, Arc<PagerHub>)> = OnceLock::new();

    /// The hub is process-wide, so the CDA may be started again in the same
    /// process (e.g. in tests) as long as the pager configuration is unchanged.
    fn ensure_same_config(active: &PagerConfig, config: &PagerConfig) -> Result<(), PagerError> {
        if active == config {
            Ok(())
        } else {
            Err(PagerError::AlreadyInitialized)
        }
    }

    pub fn init(config: &PagerConfig) -> Result<(), PagerError> {
        if !config.enabled {
            return Ok(());
        }
        if let Some((active, _)) = HUB.get() {
            return ensure_same_config(active, config);
        }
        let hub = PagerHub::new(*config)?;
        if HUB.set((*config, hub)).is_err() {
            let (active, _) = HUB.get().ok_or(PagerError::AlreadyInitialized)?;
            return ensure_same_config(active, config);
        }
        tracing::info!(
            pool_size = %config.pool_size,
            page_size = %config.page_size,
            prefetch_size = %config.prefetch_size,
            eviction = config.eviction.as_str(),
            "Userfaultfd pager enabled"
        );
        Ok(())
    }

    pub fn open_file(path: &str) -> Result<Option<PagedRegionHandle>, PagerError> {
        HUB.get().map(|(_, hub)| hub.open_file(path)).transpose()
    }

    pub fn stats() -> Option<crate::PagerStats> {
        HUB.get().map(|(_, hub)| hub.stats())
    }
}

#[cfg(not(target_os = "linux"))]
mod global {
    use crate::{PagedRegionHandle, PagerConfig, PagerError};

    pub fn init(config: &PagerConfig) -> Result<(), PagerError> {
        if config.enabled {
            Err(PagerError::Unsupported)
        } else {
            Ok(())
        }
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "Signature must match the Linux implementation"
    )]
    pub fn open_file(_path: &str) -> Result<Option<PagedRegionHandle>, PagerError> {
        Ok(None)
    }
}

/// Creates the process-wide pager hub. Does nothing if `config.enabled` is
/// `false` or the hub is already running with the same configuration.
///
/// # Errors
/// Returns an error if the configuration is invalid, userfaultfd is not
/// available, the pager was already initialized with a different
/// configuration, or the platform is not Linux.
pub fn init(config: &PagerConfig) -> Result<(), PagerError> {
    global::init(config)
}

/// Opens `path` through the global pager.
///
/// Returns `Ok(None)` if the pager is not enabled, in which case the caller
/// should load the file by other means.
///
/// # Errors
/// Returns an error if the file cannot be opened or registered with the pager.
pub fn open_file(path: &str) -> Result<Option<PagedRegionHandle>, PagerError> {
    global::open_file(path)
}

/// Snapshot of the global pager counters, `None` if the pager is not active.
#[cfg(target_os = "linux")]
#[must_use]
pub fn stats() -> Option<PagerStats> {
    global::stats()
}
