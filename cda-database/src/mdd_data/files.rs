/*
 * SPDX-FileCopyrightText: 2025 Copyright (c) Contributors to the Eclipse Foundation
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

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use cda_interfaces::{
    HashMap, dlt_ctx,
    mdd_chunks::{Chunk, ChunkMetaData, MddError},
};
use tokio::sync::{Notify, RwLock};

use crate::mdd_data::load_chunk;

const CACHE_LIFETIME: Duration = Duration::from_secs(60 * 5);

pub struct EmbeddedFileStore {
    mdd_path: String,
    files: Arc<RwLock<HashMap<String, CacheEntry>>>,
    release_requested: Arc<Notify>,
    expiry: tokio::task::JoinHandle<()>,
}

struct CacheEntry {
    last_accessed: Option<Instant>,
    chunk: Chunk,
}

impl EmbeddedFileStore {
    /// Creates a store and starts automatic cache expiry.
    ///
    /// The task drops payloads that have not been accessed for `CACHE_LIFETIME`
    /// and is aborted when the store is dropped. Its name is observability only,
    /// so a path without a file name uses a placeholder.
    ///
    /// # Panics
    /// Panics if called outside a Tokio runtime.
    #[tracing::instrument(skip_all,
        fields(
            dlt_context = dlt_ctx!("DB"),
        )
    )]
    #[must_use]
    pub fn new(mdd_path: String, files: Vec<Chunk>) -> Self {
        let files = Arc::new(RwLock::new(
            files
                .into_iter()
                .map(|chunk| {
                    (
                        uuid::Uuid::new_v4().to_string(),
                        CacheEntry {
                            last_accessed: None,
                            chunk,
                        },
                    )
                })
                .collect::<HashMap<_, _>>(),
        ));

        let mdd_name = Path::new(&mdd_path).file_name().map_or_else(
            || "unnamed".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );
        let expiry_files = Arc::clone(&files);
        let release_requested = Arc::new(Notify::new());
        let expiry_release_requested = Arc::clone(&release_requested);
        let expiry =
            cda_interfaces::spawn_named!(&format!("embedded-files-cache-{mdd_name}"), async move {
                loop {
                    let next_expiration = {
                        let now = Instant::now();
                        let mut files_lock = expiry_files.write().await;
                        files_lock
                            .values_mut()
                            .filter_map(|entry| {
                                entry.last_accessed.map(|last_accessed| {
                                    let elapsed = now.duration_since(last_accessed);
                                    if let Some(lifetime) = CACHE_LIFETIME.checked_sub(elapsed) {
                                        Some(lifetime)
                                    } else {
                                        tracing::debug!(
                                            file_name = %entry.chunk.meta_data.name,
                                            elapsed = ?elapsed,
                                            cache_lifetime = ?CACHE_LIFETIME,
                                            "Removing expired cache entry for file"
                                        );
                                        entry.chunk.payload = None;
                                        None
                                    }
                                })
                            })
                            .flatten()
                            .min()
                    };

                    let sleep_time = if let Some(duration) = next_expiration {
                        duration
                    } else {
                        CACHE_LIFETIME
                    };
                    if tokio::time::timeout(sleep_time, expiry_release_requested.notified())
                        .await
                        .is_ok()
                    {
                        for entry in expiry_files.write().await.values_mut() {
                            entry.last_accessed = None;
                            entry.chunk.payload = None;
                        }
                    }
                }
            });
        Self {
            mdd_path,
            files,
            release_requested,
            expiry,
        }
    }

    /// Requests the expiry task to drop every cached payload.
    ///
    /// Called when the owning `EcuManager` unloads its database. The request
    /// does not wait for an in-flight load; eviction happens asynchronously and
    /// can also clear payloads cached after the request.
    pub fn request_release(&self) {
        self.release_requested.notify_one();
    }
}

impl Drop for EmbeddedFileStore {
    fn drop(&mut self) {
        self.expiry.abort();
    }
}

impl cda_interfaces::mdd_chunks::EmbeddedFiles for EmbeddedFileStore {
    async fn list(&self) -> HashMap<String, ChunkMetaData> {
        self.files
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), v.chunk.meta_data.clone()))
            .collect()
    }

    /// Retrieves the data of a file along with its metadata by its ID.
    /// # Errors
    /// If the file with the given ID does not exist, it returns an `MddError::InvalidParameter`.
    /// Also returns the errors from `load_chunk` if the chunk data cannot be read or
    /// parsed correctly.
    async fn get(&self, id: &str) -> Result<(ChunkMetaData, Bytes), MddError> {
        let mut files = self.files.write().await;
        files.get_mut(id).map_or(
            Err(MddError::InvalidParameter(format!(
                "No file with name {id} found"
            ))),
            |cache| {
                cache.last_accessed = Some(Instant::now());
                Ok((
                    cache.chunk.meta_data.clone(),
                    load_chunk(&mut cache.chunk, &self.mdd_path)?.clone(),
                ))
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use cda_interfaces::mdd_chunks::{ChunkType, EmbeddedFiles};

    use super::*;

    fn cached_chunk(name: &str, data: &'static [u8]) -> Chunk {
        Chunk {
            payload: Some(Bytes::from_static(data)),
            meta_data: ChunkMetaData {
                type_: ChunkType::EmbeddedFile,
                name: name.to_owned(),
                uncompressed_size: u64::try_from(data.len()).expect("chunk size"),
                content_type: None,
            },
            index: 0,
        }
    }

    async fn wait_for_release(store: &EmbeddedFileStore) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if store
                    .files
                    .read()
                    .await
                    .values()
                    .all(|entry| entry.chunk.payload.is_none() && entry.last_accessed.is_none())
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cache release completed");
    }

    #[tokio::test]
    async fn release_request_clears_cached_payloads_and_access_times() {
        let store = EmbeddedFileStore::new(
            String::new(),
            vec![
                cached_chunk("one", b"first"),
                cached_chunk("two", b"second"),
            ],
        );
        let files = store.list().await;
        assert_eq!(files.len(), 2);
        for id in files.keys() {
            store.get(id).await.expect("cached file");
        }

        {
            let entries = store.files.read().await;
            assert!(
                entries.values().all(|entry| {
                    entry.chunk.payload.is_some() && entry.last_accessed.is_some()
                })
            );
        }

        store.request_release();
        wait_for_release(&store).await;

        let entries = store.files.read().await;
        assert_eq!(entries.len(), 2);
        assert!(
            entries
                .values()
                .all(|entry| { entry.chunk.payload.is_none() && entry.last_accessed.is_none() })
        );
    }

    #[tokio::test]
    async fn release_request_does_not_wait_for_busy_store() {
        let store = EmbeddedFileStore::new(String::new(), vec![cached_chunk("one", b"first")]);
        let mut entries = store.files.write().await;

        store.request_release();
        store.request_release();
        tokio::task::yield_now().await;

        let entry = entries.values_mut().next().expect("cached entry");
        entry.last_accessed = Some(Instant::now());
        entry.chunk.payload = Some(Bytes::from_static(b"new data"));
        drop(entries);

        wait_for_release(&store).await;
        assert_eq!(store.files.read().await.len(), 1);
    }

    #[tokio::test]
    async fn dropping_store_cancels_expiry_task() {
        let store = EmbeddedFileStore::new(String::new(), Vec::new());
        let task = store.expiry.abort_handle();
        let files = Arc::downgrade(&store.files);
        assert!(!task.is_finished());

        drop(store);

        tokio::time::timeout(Duration::from_secs(2), async {
            while !task.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("expiry task cancelled");
        assert!(files.upgrade().is_none());
    }
}
