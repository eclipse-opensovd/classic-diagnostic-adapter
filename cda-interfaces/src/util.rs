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
use crate::{DiagServiceError, service_ids};

/// Earliest timestamp RFC 3339 can express, `0000-01-01T00:00:00Z`: it only allows
/// four-digit years. The latest is [`jiff::Timestamp::MAX`], `9999-12-30T22:00:00Z`.
const RFC3339_MIN: jiff::Timestamp = jiff::Timestamp::constant(-62_167_219_200, 0);

/// `time` as [`jiff::Timestamp`], `None` if it is outside the range RFC 3339 can express.
fn rfc3339_timestamp(time: std::time::SystemTime) -> Option<jiff::Timestamp> {
    jiff::Timestamp::try_from(time)
        .ok()
        .filter(|timestamp| *timestamp >= RFC3339_MIN)
}

/// Whether [`system_time_to_rfc3339`] can format `time` without clamping it, i.e.
/// it lies between `0000-01-01T00:00:00Z` and `9999-12-30T22:00:00Z`.
#[must_use]
pub fn is_rfc3339_representable(time: std::time::SystemTime) -> bool {
    rfc3339_timestamp(time).is_some()
}

/// Formats a point in time as an RFC 3339 timestamp as used by the SOVD API.
///
/// The timestamp is always expressed in UTC with second precision and the `Z`
/// suffix, e.g. `2026-01-02T03:04:05Z`. Points in time RFC 3339 cannot express
/// (see [`is_rfc3339_representable`]) are clamped to the nearest one it can.
#[must_use]
pub fn system_time_to_rfc3339(time: std::time::SystemTime) -> String {
    let timestamp = rfc3339_timestamp(time).unwrap_or(if time < std::time::UNIX_EPOCH {
        RFC3339_MIN
    } else {
        jiff::Timestamp::MAX
    });
    jiff::fmt::temporal::DateTimePrinter::new()
        .precision(Some(0))
        .timestamp_to_string(&timestamp)
}

/// Parses an RFC 3339 timestamp. `None` if it is invalid, outside the range RFC 3339
/// can express, or not representable as [`SystemTime`](std::time::SystemTime) on this
/// platform, e.g. before 1601 on Windows.
#[must_use]
pub fn rfc3339_to_system_time(value: &str) -> Option<std::time::SystemTime> {
    let since_epoch = value
        .parse::<jiff::Timestamp>()
        .ok()
        .filter(|timestamp| *timestamp >= RFC3339_MIN)?
        .as_duration();
    if since_epoch.is_negative() {
        std::time::UNIX_EPOCH.checked_sub(since_epoch.unsigned_abs())
    } else {
        std::time::UNIX_EPOCH.checked_add(since_epoch.unsigned_abs())
    }
}

pub mod tracing {
    use std::{
        fmt,
        sync::atomic::{AtomicBool, Ordering},
    };

    /// Bytes logged by [`Hex`] if no other limit is given.
    pub const DEFAULT_MAX_LOGGED_BYTES: usize = 32;

    /// Bytes for logs as upper case hex without separators (`22F190`), see ADR-009.
    /// Data longer than the limit is truncated and followed by its total length.
    pub struct Hex<'a> {
        data: &'a [u8],
        max_len: usize,
    }

    impl<'a> Hex<'a> {
        /// Logs at most [`DEFAULT_MAX_LOGGED_BYTES`] bytes of `data`.
        #[must_use]
        pub fn new(data: &'a [u8]) -> Self {
            Self::truncated(data, DEFAULT_MAX_LOGGED_BYTES)
        }

        /// Logs at most `max_len` bytes of `data`.
        #[must_use]
        pub fn truncated(data: &'a [u8], max_len: usize) -> Self {
            Self { data, max_len }
        }
    }

    impl fmt::Display for Hex<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            for byte in self.data.iter().take(self.max_len) {
                write!(f, "{byte:02X}")?;
            }
            if self.data.len() > self.max_len {
                write!(f, "..({} bytes)", self.data.len())?;
            }
            Ok(())
        }
    }

    impl fmt::Debug for Hex<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt::Display::fmt(self, f)
        }
    }

    static LOG_SENSITIVE_DATA: AtomicBool = AtomicBool::new(false);

    /// Enables logging of data that may contain customer data, like the payload of UDS
    /// messages (e.g. the VIN). Meant for development only, see ADR-009.
    pub fn set_log_sensitive_data(enabled: bool) {
        LOG_SENSITIVE_DATA.store(enabled, Ordering::Relaxed);
    }

    /// Whether data that may contain customer data is logged, see
    /// [`set_log_sensitive_data`].
    #[must_use]
    pub fn log_sensitive_data() -> bool {
        LOG_SENSITIVE_DATA.load(Ordering::Relaxed)
    }

    /// Data that may contain customer data, formatted like [`Hex`] if
    /// [`log_sensitive_data`] is enabled and only with its length otherwise.
    pub struct SensitiveHex<'a>(Hex<'a>);

    impl<'a> SensitiveHex<'a> {
        /// Logs at most `max_len` bytes of `data`.
        #[must_use]
        pub fn truncated(data: &'a [u8], max_len: usize) -> Self {
            Self(Hex::truncated(data, max_len))
        }
    }

    impl fmt::Display for SensitiveHex<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            if log_sensitive_data() {
                self.0.fmt(f)
            } else {
                write!(f, "({} bytes, redacted)", self.0.data.len())
            }
        }
    }

    impl fmt::Debug for SensitiveHex<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt::Display::fmt(self, f)
        }
    }

    /// A UDS message for logs, formatted like [`Hex`]. Security access and authentication
    /// messages carry seeds, keys and certificates, so only their SID and sub-function are
    /// logged. Other messages may carry customer data (e.g. the VIN), so unless
    /// [`log_sensitive_data`] is enabled only their SID and identifier (e.g. DID or
    /// routine id) are logged.
    pub struct UdsHex<'a>(Hex<'a>);

    impl<'a> UdsHex<'a> {
        #[must_use]
        pub fn new(data: &'a [u8]) -> Self {
            Self(Hex::new(data))
        }
    }

    /// Request and positive response SIDs of security access (0x27) and authentication
    /// (0x29).
    const SECRET_SIDS: [u8; 4] = [0x27, 0x67, 0x29, 0x69];
    /// SID and sub-function.
    const SECRET_PREFIX_LEN: usize = 2;
    /// Request and positive response SIDs of routine control (0x31).
    const ROUTINE_CONTROL_SIDS: [u8; 2] = [0x31, 0x71];
    /// SID, sub-function and routine id.
    const ROUTINE_CONTROL_PREFIX_LEN: usize = 4;
    /// Request and positive response SIDs identifying their data by a two byte DID: read
    /// (0x22) and write (0x2E) data by identifier, read scaling data (0x24) and input
    /// output control (0x2F).
    const DID_SIDS: [u8; 8] = [0x22, 0x62, 0x2E, 0x6E, 0x24, 0x64, 0x2F, 0x6F];
    /// SID and DID.
    const DID_PREFIX_LEN: usize = 3;
    /// Negative responses are logged complete (`7F` SID NRC).
    const NEGATIVE_RESPONSE_LEN: usize = 3;
    /// SID and sub-function, or SID and the first parameter byte (e.g. the block sequence
    /// counter of transfer data). Further bytes may be data, like a memory address.
    const DEFAULT_PREFIX_LEN: usize = 2;

    fn fmt_uds(data: &[u8], log_sensitive_data: bool, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix_len = match data {
            [sid, ..] if SECRET_SIDS.contains(sid) => SECRET_PREFIX_LEN,
            _ if log_sensitive_data => return fmt::Display::fmt(&Hex::new(data), f),
            [crate::service_ids::NEGATIVE_RESPONSE, ..] => NEGATIVE_RESPONSE_LEN,
            [sid, ..] if ROUTINE_CONTROL_SIDS.contains(sid) => ROUTINE_CONTROL_PREFIX_LEN,
            [sid, ..] if DID_SIDS.contains(sid) => DID_PREFIX_LEN,
            _ => DEFAULT_PREFIX_LEN,
        };
        match data.get(..prefix_len) {
            Some(prefix) if data.len() > prefix_len => {
                write!(f, "{}..({} bytes, redacted)", Hex::new(prefix), data.len())
            }
            _ => fmt::Display::fmt(&Hex::new(data), f),
        }
    }

    impl fmt::Display for UdsHex<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt_uds(self.0.data, log_sensitive_data(), f)
        }
    }

    impl fmt::Debug for UdsHex<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            fmt::Display::fmt(self, f)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn hex_is_upper_case_and_truncated() {
            assert_eq!(Hex::new(&[0x22, 0xF1, 0x90]).to_string(), "22F190");
            assert_eq!(Hex::new(&[]).to_string(), "");
            assert_eq!(
                Hex::truncated(&[0x62, 0xF1, 0x90, 0x53], 2).to_string(),
                "62F1..(4 bytes)"
            );
        }

        struct Uds<'a>(&'a [u8], bool);

        impl fmt::Display for Uds<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt_uds(self.0, self.1, f)
            }
        }

        fn uds(data: &[u8], log_sensitive_data: bool) -> String {
            Uds(data, log_sensitive_data).to_string()
        }

        #[test]
        fn uds_hex_redacts_security_access_and_authentication() {
            for log_sensitive_data in [false, true] {
                assert_eq!(
                    uds(&[0x27, 0x08, 0x0D, 0x0E], log_sensitive_data),
                    "2708..(4 bytes, redacted)"
                );
                assert_eq!(
                    uds(&[0x67, 0x07, 0x00, 0x01], log_sensitive_data),
                    "6707..(4 bytes, redacted)"
                );
                assert_eq!(uds(&[0x27, 0x07], log_sensitive_data), "2707");
                assert_eq!(uds(&[0x7F, 0x27, 0x35], log_sensitive_data), "7F2735");
            }
        }

        #[test]
        fn uds_hex_redacts_data_unless_sensitive_data_is_logged() {
            let vin = [0x62, 0xF1, 0x90, 0x57, 0x44, 0x44];
            assert_eq!(uds(&vin, false), "62F190..(6 bytes, redacted)");
            assert_eq!(uds(&vin, true), "62F190574444");
            assert_eq!(uds(&[0x22, 0xF1, 0x90], false), "22F190");
            assert_eq!(
                uds(&[0x31, 0x01, 0xFF, 0x00, 0x01], false),
                "3101FF00..(5 bytes, redacted)"
            );
            assert_eq!(uds(&[0x10, 0x03], false), "1003");
            assert_eq!(
                uds(&[0x2E, 0xF1, 0x90, 0x57, 0x44], false),
                "2EF190..(5 bytes, redacted)"
            );
            assert_eq!(uds(&[0x7F, 0x22, 0x31], false), "7F2231");
        }

        #[test]
        fn uds_hex_keeps_no_data_byte_of_other_services() {
            assert_eq!(
                uds(&[0x36, 0x01, 0xAA, 0xBB], false),
                "3601..(4 bytes, redacted)"
            );
            assert_eq!(
                uds(&[0x23, 0x44, 0x12, 0x34, 0x56, 0x78, 0x00, 0x10], false),
                "2344..(8 bytes, redacted)"
            );
            assert_eq!(
                uds(&[0x59, 0x02, 0xFF, 0x12, 0x34, 0x56, 0x08], false),
                "5902..(7 bytes, redacted)"
            );
            assert_eq!(
                uds(&[0x50, 0x03, 0x00, 0x32], false),
                "5003..(4 bytes, redacted)"
            );
        }
    }
}

pub mod tokio_ext {
    #![allow(
        unexpected_cfgs,
        reason = "tokio_unstable is a tokio-specific cfg flag required for tokio::task::Builder"
    )]

    #[macro_export]
    #[cfg(all(tokio_unstable, feature = "tokio-tracing"))]
    macro_rules! spawn_named {
        ($name:expr, $future:expr) => {
            // see: https://docs.rs/tokio/latest/src/tokio/task/builder.rs.html#87-98
            // the function always returns Ok(...)
            tokio::task::Builder::new()
                .name($name)
                .spawn($future)
                .expect("unable to spawn task")
        };
    }
    #[macro_export]
    #[cfg(not(all(tokio_unstable, feature = "tokio-tracing")))]
    macro_rules! spawn_named {
        ($name:expr, $future:expr) => {{
            // ignore the name in non-tracing builds, without evaluating it: names are often
            // built with `format!`, which would allocate on every spawn.
            let _ = || {
                let _ = &$name;
            };
            tokio::task::spawn($future)
        }};
    }

    /// Discards every message currently queued in `receiver`.
    ///
    /// A lagged receiver reports `Lagged` before its retained messages, so
    /// draining continues past it; stopping there would leave stale messages
    /// queued for the next reader.
    pub fn clear_pending_messages<M: Clone>(receiver: &mut tokio::sync::broadcast::Receiver<M>) {
        use tokio::sync::broadcast::error::TryRecvError;

        while let Ok(_) | Err(TryRecvError::Lagged(_)) = receiver.try_recv() {}
    }

    /// Sleeps for the given `duration`.
    ///
    /// # Panics
    ///
    /// Panics if `duration` is so large that adding it to the current
    /// `tokio::time::Instant` would overflow.
    pub async fn sleep_for(duration: std::time::Duration) {
        let deadline = tokio::time::Instant::now()
            .checked_add(duration)
            .expect("sleep_for: duration must not overflow tokio::time::Instant");
        tokio::time::sleep_until(deadline).await;
    }

    /// Aborts `task` and waits until it has finished. Cancellation is the
    /// expected outcome; any other end, i.e. a panic, is logged as a warning
    /// naming the task by `name`.
    pub async fn abort_and_join<T>(task: tokio::task::JoinHandle<T>, name: &str) {
        task.abort();
        if let Err(error) = task.await
            && !error.is_cancelled()
        {
            tracing::warn!(%error, task = name, "Aborted task ended abnormally");
        }
    }
}

#[cfg(feature = "test-utils")]
pub mod test_utils;

pub mod dlt_ext {
    #[macro_export]
    #[cfg(feature = "dlt-tracing")]
    macro_rules! dlt_ctx {
        ($ctx_id:expr) => {
            $ctx_id
        };
    }

    #[macro_export]
    #[cfg(not(feature = "dlt-tracing"))]
    macro_rules! dlt_ctx {
        ($ctx_id:expr) => {
            // tracing, will not include this
            // so dlt_context = dlt_ctx!("FOO")
            // with disabled dlt-tracing feature will omit the
            // dlt_context span completely
            None::<&str>
        };
    }
}

pub mod serde_ext {

    /// Deserializes a `HashMap<String, V, S>` from a map with string keys that may
    /// be decimal (`"16"`) or hexadecimal (`"0x10"`, `"0X10"`). All keys are validated
    /// as valid `u8` values (0-255) and normalized to their decimal string representation.
    /// This can be used i.e. for configuration where figment / toml parse do not
    /// natively support integer keys.
    ///
    /// # Example
    ///
    /// Both `"0x10"` and `"16"` in the input will be stored under the key `"16"`.
    ///
    /// # Errors
    ///
    /// Returns a deserialization error if a key is not a valid `u8` in either format.
    pub mod normalized_u8_key_map {
        use std::{collections::HashMap, fmt, hash::BuildHasher};

        use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};

        /// Parses a string as a `u8` in decimal or hexadecimal (`0x`/`0X` prefix) format
        /// and returns its decimal string representation.
        ///
        /// # Errors
        /// Returns an error if the string is not a valid `u8` in either format.
        pub fn deserialize<'de, D, V, S>(deserializer: D) -> Result<HashMap<String, V, S>, D::Error>
        where
            D: Deserializer<'de>,
            V: Deserialize<'de>,
            S: BuildHasher + Default,
        {
            struct NormalizedVisitor<V, S>(std::marker::PhantomData<(V, S)>);

            impl<'de, V, S> Visitor<'de> for NormalizedVisitor<V, S>
            where
                V: Deserialize<'de>,
                S: BuildHasher + Default,
            {
                type Value = HashMap<String, V, S>;

                fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                    formatter.write_str("a map with u8 keys (decimal or 0x hex)")
                }

                fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
                where
                    M: MapAccess<'de>,
                {
                    let mut map = HashMap::with_capacity_and_hasher(
                        access.size_hint().unwrap_or(0),
                        S::default(),
                    );

                    while let Some((key, value)) = access.next_entry::<String, V>()? {
                        let normalized = normalize_key(&key).map_err(de::Error::custom)?;
                        map.insert(normalized, value);
                    }

                    Ok(map)
                }
            }

            deserializer.deserialize_map(NormalizedVisitor(std::marker::PhantomData))
        }

        fn normalize_key(s: &str) -> Result<String, String> {
            use crate::util::try_strip_hex_prefix;
            let s = s.trim();
            if let Some(hex) = try_strip_hex_prefix(s) {
                u8::from_str_radix(hex, 16)
            } else {
                s.parse::<u8>()
            }
            .map(|v| v.to_string())
            .map_err(|e| format!("Invalid hex number: {s}, error={e}"))
        }
    }
}

pub mod std_ext {
    #[inline]
    pub fn lock_read<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
        match lock.read() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::error!("RwLock poisoned, clearing poisoned state");
                lock.clear_poison();
                poisoned.into_inner()
            }
        }
    }

    #[inline]
    pub fn lock_write<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
        match lock.write() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::error!("RwLock poisoned, clearing poisoned state");
                lock.clear_poison();
                poisoned.into_inner()
            }
        }
    }

    #[inline]
    pub fn lock_mutex<T>(lock: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        match lock.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::error!("Mutex poisoned, clearing poisoned state");
                lock.clear_poison();
                poisoned.into_inner()
            }
        }
    }
}

/// Pad a byte slice to 4 bytes for u32 conversion.
/// # Errors
/// Returns `DiagServiceError::ParameterConversionError` if the input slice is longer than 4 bytes.
pub fn u32_padded_bytes(data: &[u8]) -> Result<[u8; 4], DiagServiceError> {
    if data.len() > 4 {
        return Err(DiagServiceError::ParameterConversionError(format!(
            "Invalid data length for I32: {}",
            data.len()
        )));
    }
    let padd = 4usize.saturating_sub(data.len());
    let bytes: [u8; 4] = if padd != 0 {
        let mut padded: Vec<u8> = vec![0u8; padd];
        padded.extend(data.to_vec());
        padded.try_into().map_err(|_| {
            DiagServiceError::ParameterConversionError(
                "The padded 4 byte value can never exceed the 4 bytes".to_owned(),
            )
        })?
    } else {
        data.try_into().map_err(|_| {
            DiagServiceError::ParameterConversionError(
                "Converting an < 4 byte vector into a 4 byte array.".to_owned(),
            )
        })?
    };
    Ok(bytes)
}
/// Pad a byte slice to 8 bytes for f64 conversion.
/// # Errors
/// Returns `DiagServiceError::ParameterConversionError` if the input slice is longer than
/// 8 bytes.
pub fn f64_padded_bytes(data: &[u8]) -> Result<[u8; 8], DiagServiceError> {
    if data.len() > 8 {
        return Err(DiagServiceError::ParameterConversionError(format!(
            "Invalid data length for F64: {}",
            data.len()
        )));
    }
    let padd = 8usize.saturating_sub(data.len());
    let bytes: [u8; 8] = if padd != 0 {
        let mut padded: Vec<u8> = vec![0u8; padd];
        padded.extend(data.to_vec());
        padded.try_into().map_err(|_| {
            DiagServiceError::ParameterConversionError(
                "The padded 8 byte value can never exceed the 8 bytes".to_owned(),
            )
        })?
    } else {
        data.try_into().map_err(|_| {
            DiagServiceError::ParameterConversionError(
                "Converting an < 8 byte vector into an 8 byte array.".to_owned(),
            )
        })?
    };
    Ok(bytes)
}

/// Decode a hex string into a byte vector.
/// If the string has an odd length, it is padded with a leading '0' for the last byte.
/// Example: "A3F" -> [0xA3, 0x0F]
/// # Errors
/// Returns `DiagServiceError::ParameterConversionError` if the string contains
/// non-hex characters or is otherwise invalid.
pub fn decode_hex(value: &str) -> Result<Vec<u8>, DiagServiceError> {
    if !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(DiagServiceError::ParameterConversionError(
            "Non-hex character found".to_owned(),
        ));
    }

    let value = if value.len().is_multiple_of(2) {
        value
    } else {
        // Odd length: pad the last character with a leading '0'
        let first_part = value.get(..value.len().saturating_sub(1)).ok_or_else(|| {
            DiagServiceError::ParameterConversionError("Invalid hex string length".to_owned())
        })?;
        let last_char = value.get(value.len().saturating_sub(1)..).ok_or_else(|| {
            DiagServiceError::ParameterConversionError("Invalid hex string length".to_owned())
        })?;
        &format!("{first_part}0{last_char}")
    };

    hex::decode(value).map_err(|e| {
        DiagServiceError::ParameterConversionError(format!("Invalid hex value, error={e}"))
    })
}

/// Read a given number of bits from the data slice starting at the given bit position.
/// Used to extract bits from a PDU payload.
/// # Arguments
/// * `bit_len` - Number of bits to extract.
/// * `bit_pos` - Bit position to start, counting starts at least significant bit.
///   Valid range is 0..=7.
/// * `data` - Source data slice.
/// # Errors
/// * `DiagServiceError::BadPayload` - If the bit position is out of range,
///   or if the bit length is zero, or if the bit position + length exceeds data length.
/// # Returns
/// A vector containing the extracted bits packed into bytes.
pub fn extract_bits(
    bit_len: usize,
    bit_pos: usize,
    data: &[u8],
) -> Result<Vec<u8>, DiagServiceError> {
    if bit_pos > 7 {
        return Err(DiagServiceError::BadPayload(format!(
            "BitPosition range is 0..=7, got {bit_pos}",
        )));
    }

    if bit_len == 0 {
        return Err(DiagServiceError::BadPayload(
            "Cannot extract 0 bits".to_owned(),
        ));
    }

    if bit_pos
        .checked_add(bit_len)
        .ok_or_else(|| DiagServiceError::BadPayload("Bit operation overflow".to_owned()))?
        > data
            .len()
            .checked_mul(8)
            .ok_or_else(|| DiagServiceError::BadPayload("Bit operation overflow".to_owned()))?
    {
        return Err(DiagServiceError::BadPayload(format!(
            "Bit position {bit_pos} with length {bit_len} exceeds data length {} bits",
            data.len().saturating_mul(8)
        )));
    }

    let result_byte_count = bit_len.div_ceil(8);
    let mut result_bytes = vec![0u8; result_byte_count];

    for i in 0..bit_len {
        let src_bit_index = bit_pos
            .checked_add(i)
            .ok_or_else(|| DiagServiceError::BadPayload("Bit index overflow".to_owned()))?;
        let src_byte_index = data
            .len()
            .saturating_sub(src_bit_index / 8)
            .saturating_sub(1);
        let src_bit_offset = src_bit_index % 8;

        let bit_value = data
            .get(src_byte_index)
            .ok_or_else(|| {
                DiagServiceError::BadPayload("Source byte index out of bounds".to_owned())
            })
            .map(|byte| (byte >> src_bit_offset) & 1)?;

        let dst_byte_index = result_byte_count.saturating_sub(i / 8).saturating_sub(1);
        let dst_bit_offset = i % 8;

        set_bit_checked(
            &mut result_bytes,
            dst_byte_index,
            dst_bit_offset,
            bit_value,
            false,
        )?;
    }

    Ok(result_bytes)
}

/// Set a bit in the result byte slice at the given byte index
/// and bit offset and optionally clear it first.
/// # Errors
/// Returns `DiagServiceError::BadPayload` if the destination byte index is out of bounds.
#[inline]
pub fn set_bit_checked(
    result_bytes: &mut [u8],
    dst_byte_index: usize,
    dst_bit_offset: usize,
    bit_value: u8,
    clear_bit: bool,
) -> Result<(), DiagServiceError> {
    if let Some(byte) = result_bytes.get_mut(dst_byte_index) {
        if clear_bit {
            *byte &= !(1 << dst_bit_offset);
        }
        *byte |= (bit_value & 1) << dst_bit_offset;
        Ok(())
    } else {
        Err(DiagServiceError::BadPayload(
            "Destination byte index out of bounds".to_owned(),
        ))
    }
}

/// Fast ASCII-only case-insensitive prefix check without allocations.
/// Returns true if `text` starts with `prefix`.
#[inline]
#[must_use]
pub fn starts_with_ignore_ascii_case(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text
            .get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
}

/// Fast ASCII-only case-insensitive substring check without allocations.
/// Returns true if `text` contains `needle` as a substring.
#[inline]
#[must_use]
pub fn contains_ignore_ascii_case(text: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > text.len() {
        return false;
    }
    text.as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

/// Fast ASCII-only case-insensitive suffix check without allocations.
/// Returns true if `text` ends with `suffix`.
#[inline]
#[must_use]
pub fn ends_with_ignore_ascii_case(text: &str, suffix: &str) -> bool {
    text.len() >= suffix.len()
        && text
            .get(text.len().saturating_sub(suffix.len())..)
            .is_some_and(|s| s.eq_ignore_ascii_case(suffix))
}

/// Tries to extract the SID from positive and negative responses
/// # Errors
/// - `DiagServiceError` in case the SID is missing
#[inline]
pub fn try_extract_sid_from_payload(payload: &[u8]) -> Result<u8, DiagServiceError> {
    let sid = match payload {
        [service_ids::NEGATIVE_RESPONSE, sid_nrq, ..] => *sid_nrq,
        [service_ids::NEGATIVE_RESPONSE] => {
            return Err(DiagServiceError::BadPayload(
                "NRC without accompanying SID_RQ received".to_owned(),
            ));
        }
        [sid, ..] => *sid,
        [] => {
            return Err(DiagServiceError::BadPayload(
                "Missing service id".to_owned(),
            ));
        }
    };
    Ok(sid)
}

/// Whether `response` belongs to a request with SID `request_sid`: its
/// positive response (SID with the response bit set) or a negative
/// response (`7F <SID> <NRC>`). Used to tell the answer apart from
/// unrelated traffic on a shared channel.
#[must_use]
pub fn uds_response_matches_request_sid(request_sid: u8, response: &[u8]) -> bool {
    if response.first() == Some(&crate::service_ids::NEGATIVE_RESPONSE) {
        response.get(1) == Some(&request_sid)
    } else {
        response.first() == Some(&(request_sid | crate::UDS_ID_RESPONSE_BITMASK))
    }
}

/// Strip a single `0x` or `0X` prefix from `s`, returning the remainder.
/// Returns the original slice when no hex prefix is present.
#[must_use]
pub fn strip_hex_prefix(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

/// Strip a single `0x` or `0X` prefix from `s`, returning `Some(remainder)`
/// when present, or `None` when no prefix is found.
#[must_use]
pub fn try_strip_hex_prefix(s: &str) -> Option<&str> {
    let rest = strip_hex_prefix(s);
    if rest.len() == s.len() {
        None
    } else {
        Some(rest)
    }
}

/// Parse a `u32` given either as decimal (`2015`) or `0x`-prefixed hex
/// (`0x7DF`), as CAN IDs appear in MDD com-params and config files.
/// # Errors
/// Returns the integer parse error message when `input` is neither.
pub fn parse_u32_maybe_hex(input: &str) -> Result<u32, String> {
    if let Some(hex_str) = try_strip_hex_prefix(input) {
        u32::from_str_radix(hex_str, 16).map_err(|e| format!("{e:?}"))
    } else {
        input.parse::<u32>().map_err(|e| format!("{e:?}"))
    }
}

/// Normalize a display-hex value for comparison: per whitespace-separated
/// token, strip a `0x`/`0X` prefix and uppercase, then concatenate.
/// Example: `"0x04 0x80"` and `"0480"` both normalize to `"0480"`.
#[must_use]
pub fn normalize_hex(value: &str) -> String {
    value
        .split_whitespace()
        .map(|token| strip_hex_prefix(token).to_ascii_uppercase())
        .collect()
}

/// Notation of a hex coded byte string, e.g. to answer in the notation of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexNotation {
    /// One leading `0x` for all bytes, e.g. `0x22F190`.
    PrefixedCompact,
    /// No prefix, e.g. `22F190` or `22 F1 90`.
    Compact,
    /// `0x` before every byte, e.g. `0x22 0xF1 0x90`, the default hex output
    /// of [`crate::BinaryEncoding::Hex`].
    PerByte,
}

impl HexNotation {
    /// Detects the notation of a hex value. Spaces and commas between the
    /// bytes are not part of the notation; mixed notations fall back to
    /// [`HexNotation::PerByte`].
    #[must_use]
    pub fn detect(value: &str) -> Self {
        let has_prefix = |t: &str| try_strip_hex_prefix(t).is_some();
        let mut tokens = value
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|t| !t.is_empty());
        let first_prefixed = tokens.next().is_some_and(has_prefix);
        let more_prefixed = tokens.any(has_prefix);
        match (first_prefixed, more_prefixed) {
            (false, false) => HexNotation::Compact,
            (true, false) => HexNotation::PrefixedCompact,
            _ => HexNotation::PerByte,
        }
    }

    /// Encodes `data` as upper case hex in this notation. Empty data is an
    /// empty string.
    #[must_use]
    pub fn encode(self, data: &[u8]) -> String {
        match self {
            HexNotation::PerByte => crate::BinaryEncoding::Hex.encode(data),
            HexNotation::Compact => hex::encode_upper(data),
            HexNotation::PrefixedCompact if data.is_empty() => String::new(),
            HexNotation::PrefixedCompact => format!("0x{}", hex::encode_upper(data)),
        }
    }
}

/// Compare a byte-field parameter against a variant pattern's expected value.
///
/// A decoded `ByteField` serializes as space-separated `0x`-prefixed bytes
/// (e.g. `"0x04 0x80"`), while variant patterns in real-world MDDs carry the
/// expected coded value as a bare hex string (e.g. `"0480"`). Those can never
/// be equal verbatim, so byte-field values get compared on normalized hex.
///
/// The normalization applies only when the received value is exactly the
/// byte-field serialization: ASCII values (which may legitimately contain
/// `0x` or differ only in case) keep the strict comparison of the caller.
#[must_use]
pub fn byte_field_matches_hex_pattern(received: &str, expected: &str) -> bool {
    fn is_byte_field_repr(value: &str) -> bool {
        !value.is_empty()
            && value.split(' ').all(|token| {
                token.len() == 4
                    && try_strip_hex_prefix(token)
                        .is_some_and(|hex| hex.chars().all(|c| c.is_ascii_hexdigit()))
            })
    }

    is_byte_field_repr(received) && normalize_hex(received) == normalize_hex(expected)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    #[test]
    fn formats_utc_with_z_suffix_and_second_precision() {
        let time = UNIX_EPOCH + Duration::from_millis(1_767_323_045_678);
        assert_eq!(system_time_to_rfc3339(time), "2026-01-02T03:04:05Z");
    }

    #[test]
    fn formats_unix_epoch() {
        assert_eq!(system_time_to_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn formats_out_of_range_time_clamped() {
        // About 20000 years after the epoch, beyond the RFC 3339 year range.
        let after = UNIX_EPOCH + Duration::from_secs(632_448_000_000);
        assert_eq!(system_time_to_rfc3339(after), "9999-12-30T22:00:00Z");
        // One second before year 0, which RFC 3339 cannot express.
        let before = UNIX_EPOCH
            .checked_sub(Duration::from_secs(62_167_219_201))
            .unwrap();
        assert_eq!(system_time_to_rfc3339(before), "0000-01-01T00:00:00Z");
    }

    #[test]
    fn rfc3339_representable_range() {
        let year_0 = UNIX_EPOCH
            .checked_sub(Duration::from_secs(62_167_219_200))
            .unwrap();
        assert!(is_rfc3339_representable(year_0));
        // use 1 second resolution for representability check as for example Windows does
        // not support 1ns steps.
        assert!(!is_rfc3339_representable(
            year_0.checked_sub(Duration::from_secs(1)).unwrap()
        ));
        // 9999-12-30T22:00:00Z, the latest time jiff can represent.
        let latest = UNIX_EPOCH + Duration::from_secs(253_402_207_200);
        assert!(is_rfc3339_representable(latest));
        assert!(!is_rfc3339_representable(latest + Duration::from_secs(1)));
    }

    #[test]
    fn rejects_years_rfc3339_cannot_express() {
        assert!(rfc3339_to_system_time("0000-01-01T00:00:00Z").is_some());
        assert_eq!(rfc3339_to_system_time("-000001-12-31T23:59:59Z"), None);
        assert_eq!(rfc3339_to_system_time("+010000-01-01T00:00:00Z"), None);
    }

    #[test]
    fn parses_rfc3339_with_offset() {
        assert_eq!(
            rfc3339_to_system_time("2026-01-02T04:04:05+01:00"),
            Some(UNIX_EPOCH + Duration::from_secs(1_767_323_045))
        );
    }

    #[test]
    fn parses_rfc3339_before_and_after_the_epoch() {
        assert_eq!(
            rfc3339_to_system_time("2026-01-02T03:04:05Z"),
            Some(UNIX_EPOCH + Duration::from_secs(1_767_323_045))
        );
        assert_eq!(
            rfc3339_to_system_time("1969-12-31T23:59:58.5Z"),
            UNIX_EPOCH.checked_sub(Duration::from_millis(1_500))
        );
        assert_eq!(rfc3339_to_system_time("not a time"), None);
    }

    /// A task that never finishes is cancelled, and one that already
    /// panicked is reported instead of propagating the panic.
    #[tokio::test]
    async fn abort_and_join_waits_for_cancelled_and_panicked_tasks() {
        let pending = tokio::spawn(std::future::pending::<()>());
        tokio_ext::abort_and_join(pending, "pending").await;

        let panicked = tokio::spawn(async { panic!("task panicked") });
        tokio::task::yield_now().await;
        tokio_ext::abort_and_join(panicked, "panicked").await;
    }

    /// A receiver that fell behind reports `Lagged` before the retained
    /// messages; draining must continue past it so nothing stale is left.
    #[test]
    fn clear_pending_messages_drains_lagged_receiver() {
        let (tx, mut rx) = tokio::sync::broadcast::channel::<u8>(2);
        for value in 0..5 {
            tx.send(value).expect("Failed to send message");
        }

        tokio_ext::clear_pending_messages(&mut rx);

        let next = rx.try_recv();
        assert!(
            matches!(
                next,
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ),
            "expected an empty receiver after clearing, got {next:?}"
        );
    }

    #[test]
    fn uds_response_matching_accepts_only_echoes_of_the_request() {
        // Positive response: request SID with the response bit set.
        assert!(uds_response_matches_request_sid(0x22, &[0x62, 0xF1, 0x90]));
        // Negative response echoing the request SID.
        assert!(uds_response_matches_request_sid(0x22, &[0x7F, 0x22, 0x31]));
        // Unrelated positive response (different SID).
        assert!(!uds_response_matches_request_sid(0x22, &[0x50, 0x03]));
        // Unrelated negative response: an ECU NRC-ing the broadcast
        // keep-alive (7F 3E 12) lands on the response ID mid-exchange and
        // must not be taken as the answer to a 0x22 request.
        assert!(!uds_response_matches_request_sid(0x22, &[0x7F, 0x3E, 0x12]));
        // Degenerate frames.
        assert!(!uds_response_matches_request_sid(0x22, &[]));
        assert!(!uds_response_matches_request_sid(0x22, &[0x7F]));
    }

    /// [[ test~sovd-api-generic-service-hex-style, Hex notation of the request is mirrored in the response, test ]]
    #[test]
    fn hex_notation_detect() {
        for (value, notation) in [
            ("0x22F190", HexNotation::PrefixedCompact),
            ("0X22f190", HexNotation::PrefixedCompact),
            ("0x22 F1 90", HexNotation::PrefixedCompact),
            ("0x22", HexNotation::PrefixedCompact),
            ("22F190", HexNotation::Compact),
            ("22 F1 90", HexNotation::Compact),
            ("22,F1,90", HexNotation::Compact),
            ("", HexNotation::Compact),
            ("0x22 0xF1 0x90", HexNotation::PerByte),
            ("0x22,0xF1", HexNotation::PerByte),
            ("22 0xF1", HexNotation::PerByte),
            ("0x22 F1 0x90", HexNotation::PerByte),
        ] {
            assert_eq!(HexNotation::detect(value), notation, "{value}");
        }
    }

    #[test]
    fn hex_notation_encode() {
        let data = [0x62, 0xF1, 0x0A];
        assert_eq!(HexNotation::PrefixedCompact.encode(&data), "0x62F10A");
        assert_eq!(HexNotation::Compact.encode(&data), "62F10A");
        assert_eq!(HexNotation::PerByte.encode(&data), "0x62 0xF1 0x0A");
        assert_eq!(HexNotation::PrefixedCompact.encode(&[]), "");
        assert_eq!(HexNotation::Compact.encode(&[]), "");
    }

    #[test]
    fn byte_field_matches_bare_hex_pattern() {
        // Single byte, as serialized by DiagDataValue::ByteField.
        assert!(byte_field_matches_hex_pattern("0x04", "04"));
        // Multi byte against a contiguous hex pattern.
        assert!(byte_field_matches_hex_pattern("0x04 0x80", "0480"));
        // Hex digit case differences must not matter.
        assert!(byte_field_matches_hex_pattern("0xAB 0xCD", "abcd"));
        // Patterns written with prefixes/spaces normalize the same way.
        assert!(byte_field_matches_hex_pattern("0x04 0x80", "0x04 0x80"));
    }

    #[test]
    fn non_byte_field_values_never_match_via_normalization() {
        // ASCII values keep the strict comparison - no hex reinterpretation.
        assert!(!byte_field_matches_hex_pattern("DA1", "da1"));
        // A value merely containing 0x is not a byte-field serialization.
        assert!(!byte_field_matches_hex_pattern("v0x10", "v10"));
        // Tokens must be exactly 0x + two hex digits.
        assert!(!byte_field_matches_hex_pattern("0x123", "123"));
        assert!(!byte_field_matches_hex_pattern("", ""));
    }

    #[test]
    fn byte_field_mismatch_stays_a_mismatch() {
        assert!(!byte_field_matches_hex_pattern("0x04 0x80", "0470"));
        assert!(!byte_field_matches_hex_pattern("0x04", "0400"));
    }
    #[test]
    fn test_extract_bits_standard_length_cases() {
        let result = extract_bits(4, 5, &[0b_1100_0011, 0b_1010_1000]).unwrap();
        assert_eq!(result, vec![0b_1101]);

        let result = extract_bits(8, 0, &[0b_1010_1000]).unwrap();
        assert_eq!(result, vec![0b_1010_1000]);

        let result = extract_bits(8, 0, &[0xFF, 0x00]).unwrap();
        assert_eq!(result, vec![0]);

        // Test standard length with byte alignment
        // 16 bits from 2 bytes, no offset
        // Should extract bytes as is since we're starting at bit 0
        let result = extract_bits(16, 0, &[0xAB, 0xCD]).unwrap();
        assert_eq!(result, vec![0xAB, 0xCD]);

        // bits are read LSB first, therefore 18 bits 1, which means 6 most significant bits = 0
        let result = extract_bits(18, 0, &[0xFF, 0xFF, 0xFF]).unwrap();
        assert_eq!(result, vec![0b_11, 0xFF, 0xFF]);

        // Extracting 13 bits starting from bit position 5
        // 101010111100110101000010 - input
        //      1010101111001101010 - from bit pos 5
        //            1111001101010 - 13 bits
        //        00011110 01101010 - 2 result bytes
        let result = extract_bits(13, 5, &[0b_1010_1011, 0b_1100_1101, 0b_0100_0010]).unwrap();
        assert_eq!(result, vec![0b_0001_1110, 0b_0110_1010]);

        // Extracting 3 bits starting from bit position 5
        // Byte 0: 0xab = 10101011
        //
        // Byte 0: -----101  --> take bits 5-7 from first byte  (total bits 3)
        let result = extract_bits(3, 5, &[0xAB]).unwrap();
        assert_eq!(result, vec![0b_101]);

        // Extracting 4 bits starting from bit position 6
        // 1111000000001111 - input
        //       1111000000 - from bit pos 6
        //          1000000 - 5 bits
        let result = extract_bits(7, 6, &[0b_1111_0000, 0b_0000_1111]).unwrap();
        assert_eq!(result, vec![0b_0100_0000]);
    }

    #[test]
    fn test_extract_bits_error_cases() {
        // Test insufficient data
        assert!(extract_bits(16, 0, &[0xAB]).is_err());

        // Test invalid bit position
        assert!(extract_bits(8, 8, &[0xFF]).is_err());

        // Test zero bits
        assert!(extract_bits(0, 0, &[0xFF]).is_err());
    }

    #[test]
    fn test_extract_bits_basic() {
        let src = [0b_1010_1010];
        let result = extract_bits(8, 0, &src).unwrap();
        assert_eq!(result, vec![0b_1010_1010]);
    }

    #[test]
    fn test_decode_hex_even_length() {
        let result = decode_hex("0A3F").unwrap();
        assert_eq!(result, vec![0x0A, 0x3F]);

        let result = decode_hex("ABCD").unwrap();
        assert_eq!(result, vec![0xAB, 0xCD]);
    }

    #[test]
    fn test_decode_hex_odd_length() {
        // Odd length: last char gets padded with leading '0'
        // "A3F" -> "A30F" -> [0xA3, 0x0F]
        let result = decode_hex("A3F").unwrap();
        assert_eq!(result, vec![0xA3, 0x0F]);

        let result = decode_hex("F").unwrap();
        assert_eq!(result, vec![0x0F]);
    }

    #[test]
    fn test_decode_hex_case_insensitive() {
        let result = decode_hex("abcd").unwrap();
        assert_eq!(result, vec![0xAB, 0xCD]);

        let result = decode_hex("AbCd").unwrap();
        assert_eq!(result, vec![0xAB, 0xCD]);
    }

    #[test]
    fn test_decode_hex_empty() {
        let result = decode_hex("").unwrap();
        assert_eq!(result, Vec::<u8>::new());
    }

    #[test]
    fn test_decode_hex_invalid_chars() {
        assert!(decode_hex("G123").is_err());
        assert!(decode_hex("12 34").is_err());
        assert!(decode_hex("0x10").is_err());
        assert!(decode_hex("12-34").is_err());
    }

    #[test]
    fn test_decode_hex_boundary_values() {
        let result = decode_hex("00").unwrap();
        assert_eq!(result, vec![0x00]);
        let result = decode_hex("FF").unwrap();
        assert_eq!(result, vec![0xFF]);
    }

    #[test]
    fn test_try_extract_sid() {
        let src_ok = [0x20, 0x10];
        let res = try_extract_sid_from_payload(&src_ok);
        assert!(res.is_ok());
        assert_eq!(res.unwrap(), 0x20);

        let nrc_ok = [service_ids::NEGATIVE_RESPONSE, 0x15];
        let res = try_extract_sid_from_payload(&nrc_ok);
        assert!(res.is_ok());
        assert_eq!(res.unwrap(), 0x15);

        // empty should error
        let res = try_extract_sid_from_payload(&[]);
        assert!(res.is_err());

        // nrc without sid should error
        let res = try_extract_sid_from_payload(&[service_ids::NEGATIVE_RESPONSE]);
        assert!(res.is_err());
    }
}
