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

use std::{borrow::Cow, fmt, str::FromStr};

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

const KIB: usize = 1024;
const MIB: usize = KIB * 1024;
const GIB: usize = MIB * 1024;

/// A size in bytes that can be configured either as a plain integer or as a
/// string with a binary unit suffix, e.g. `4096`, `"4K"`, `"5M"`, `"1GiB"`.
///
/// Suffixes are case-insensitive and always use powers of 1024:
/// `k`/`kb`/`kib`, `m`/`mb`/`mib`, `g`/`gb`/`gib` and `b` for bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteSize(pub usize);

impl ByteSize {
    /// Creates a size of `n` KiB.
    ///
    /// # Panics
    /// Panics if the size overflows `usize`.
    #[must_use]
    pub const fn kib(n: usize) -> Self {
        match n.checked_mul(KIB) {
            Some(bytes) => Self(bytes),
            None => panic!("Byte size overflow"),
        }
    }

    /// Creates a size of `n` MiB.
    ///
    /// # Panics
    /// Panics if the size overflows `usize`.
    #[must_use]
    pub const fn mib(n: usize) -> Self {
        match n.checked_mul(MIB) {
            Some(bytes) => Self(bytes),
            None => panic!("Byte size overflow"),
        }
    }

    #[must_use]
    pub const fn bytes(self) -> usize {
        self.0
    }
}

impl From<usize> for ByteSize {
    fn from(bytes: usize) -> Self {
        Self(bytes)
    }
}

impl From<ByteSize> for usize {
    fn from(size: ByteSize) -> Self {
        size.0
    }
}

impl FromStr for ByteSize {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let split = trimmed
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(trimmed.len());
        let (number, unit) = trimmed.split_at(split);
        if number.is_empty() {
            return Err(format!("Invalid byte size {s:?}: missing number"));
        }
        let value: usize = number
            .parse()
            .map_err(|e| format!("Invalid byte size {s:?}: {e}"))?;
        let multiplier = match unit.trim().to_ascii_lowercase().as_str() {
            "" | "b" => 1,
            "k" | "kb" | "kib" => KIB,
            "m" | "mb" | "mib" => MIB,
            "g" | "gb" | "gib" => GIB,
            other => {
                return Err(format!(
                    "Invalid byte size {s:?}: unknown unit {other:?} (expected B, K, M or G)"
                ));
            }
        };
        value
            .checked_mul(multiplier)
            .map(Self)
            .ok_or_else(|| format!("Invalid byte size {s:?}: value too large"))
    }
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.0;
        for (unit, suffix) in [(GIB, "G"), (MIB, "M"), (KIB, "K")] {
            if let Some(value) = bytes.checked_div(unit)
                && bytes != 0
                && bytes.is_multiple_of(unit)
            {
                return write!(f, "{value}{suffix}");
            }
        }
        write!(f, "{bytes}")
    }
}

impl Serialize for ByteSize {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.0 != 0 && self.0.is_multiple_of(KIB) {
            serializer.collect_str(self)
        } else {
            serializer.serialize_u64(self.0 as u64)
        }
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = ByteSize;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte size as integer or string such as \"4K\" or \"5M\"")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                usize::try_from(v)
                    .map(ByteSize)
                    .map_err(|_| E::custom(format!("Byte size {v} is too large")))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                usize::try_from(v)
                    .map(ByteSize)
                    .map_err(|_| E::custom(format!("Byte size {v} must not be negative")))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.parse().map_err(E::custom)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

impl JsonSchema for ByteSize {
    fn schema_name() -> Cow<'static, str> {
        "ByteSize".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Size in bytes, either an integer or a string with a binary unit \
                            suffix (K, M, G; powers of 1024), e.g. \"4K\" or \"5M\".",
            "oneOf": [
                { "type": "integer", "minimum": 0 },
                {
                    "type": "string",
                    "pattern": "^\\s*[0-9]+\\s*([kKmMgG]([iI]?[bB])?|[bB])?\\s*$"
                }
            ]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize, Serialize)]
    struct Wrapper {
        size: ByteSize,
    }

    fn parse_toml(value: &str) -> Result<ByteSize, toml::de::Error> {
        toml::from_str::<Wrapper>(&format!("size = {value}")).map(|w| w.size)
    }

    #[test]
    fn parses_valid_sizes() {
        for (input, expected) in [
            ("4096", 4096),
            ("\"4096\"", 4096),
            ("\"4k\"", 4096),
            ("\"4K\"", 4096),
            ("\"4kb\"", 4096),
            ("\"4KiB\"", 4096),
            ("\"128 k\"", 128 * KIB),
            ("\"5M\"", 5 * MIB),
            ("\"100MiB\"", 100 * MIB),
            ("\" 1 G \"", GIB),
            ("\"512b\"", 512),
        ] {
            assert_eq!(
                parse_toml(input).map(ByteSize::bytes).ok(),
                Some(expected),
                "{input}"
            );
        }
    }

    #[test]
    fn rejects_invalid_sizes() {
        for input in [
            "\"4x\"",
            "\"-1\"",
            "-1",
            "\"\"",
            "\"k\"",
            "\"1.5M\"",
            "\"99999999999999999999G\"",
        ] {
            assert!(parse_toml(input).is_err(), "{input}");
        }
    }

    #[test]
    fn round_trips() {
        for bytes in [0, 512, 4096, 6144, 128 * KIB, 100 * MIB, 2 * GIB, 4097] {
            let text = toml::to_string(&Wrapper {
                size: ByteSize(bytes),
            })
            .unwrap();
            assert_eq!(
                toml::from_str::<Wrapper>(&text).unwrap().size,
                ByteSize(bytes)
            );
        }
        assert_eq!(ByteSize::mib(100).to_string(), "100M");
        assert_eq!(ByteSize::kib(4).to_string(), "4K");
        assert_eq!(ByteSize(4097).to_string(), "4097");
    }
}
