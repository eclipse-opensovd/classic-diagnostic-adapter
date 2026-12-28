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

use std::{fmt::Debug, str::FromStr, time::Duration};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};

use crate::{
    HashMap,
    datatypes::{ComParamValue, ComplexComParamValue, Unit},
};

/// Default communication parameters for diagnostic protocols.
#[derive(Deserialize, Serialize, Clone, Debug, Default, schemars::JsonSchema)]
pub struct ComParams {
    /// UDS (Unified Diagnostic Services) communication parameters.
    pub uds: UdsComParams,
    /// DoIP-specific communication parameters.
    pub doip: DoipComParams,
    pub can: CanComParams,
    /// K-Line-specific communication parameters.
    pub kline: KLineComParams,
}

pub type ComParamName = String;

/// Schema helper for `ComParamConfig<Duration>` fields.
/// Duration does not implement `JsonSchema`, so we provide a manual schema
/// that matches the serialized shape of `ComParamConfig<Duration>`.
fn duration_param_schema(_gen: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "description":
                    "Communication parameter identifier (`CP_xxx` name from the database)."
            },
            "value": {
                "type": "object",
                "description": "Value used when the database does not provide one, \
                    or precedence is set to `Config`.",
                "properties": {
                    "secs": { "type": "integer", "minimum": 0 },
                    "nanos": { "type": "integer", "minimum": 0, "maximum": 999_999_999 }
                },
                "required": ["secs", "nanos"]
            }
        },
        "required": ["name", "value"]
    })
}

/// A named communication parameter with a configurable default value.
///
/// The database may override these defaults on a per-ECU basis.
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema, PartialEq)]
#[schemars(bound = "T: schemars::JsonSchema")]
pub struct ComParamConfig<T: Serialize + Debug> {
    /// Communication parameter identifier (`CP_xxx` name from the database).
    pub name: ComParamName,
    /// Value used when the database does not provide one, or precedence is set to `Config`.
    pub value: T,
    // Controls whether a com-parameter value is resolved from the MDD database
    // or forced from the configuration file.
    #[serde(default)]
    pub precedence: ComParamPrecedence,
}

pub trait DeserializableCompParam: Sized {
    /// Parse the com parameter from a database string representation
    /// # Errors
    /// Returns `String` if parsing fails, this might happen if the database
    /// does not provide the expected type.
    fn parse_from_db(input: &str, unit: Option<&Unit>) -> Result<Self, String>;

    /// Parse from a complex DB value (map of named sub-parameters).
    /// Default returns `Err` for types that only support simple value parsing.
    /// # Errors
    /// Returns `String` if the complex value cannot be parsed into this type.
    fn parse_from_complex(_complex: &ComplexComParamValue) -> Result<Self, String> {
        Err("Complex com param parsing not supported for this type".to_string())
    }
}

/// Custom boolean type for com parameters, to support (de)serialization from different
/// kinds of string representations.
#[derive(Clone, Debug, PartialEq)]
pub enum ComParamBool {
    True,
    False,
}

impl TryFrom<String> for ComParamBool {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.to_lowercase().as_str() {
            "enabled" | "true" | "yes" | "on" | "1" | "active" | "open" | "valid" => {
                Ok(ComParamBool::True)
            }
            "disabled" | "false" | "no" | "off" | "0" | "inactive" | "closed" | "invalid" => {
                Ok(ComParamBool::False)
            }
            _ => Err(format!("Invalid MultiValueBool '{value}'")),
        }
    }
}

impl FromStr for ComParamBool {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.to_string().try_into()
    }
}

impl<'de> Deserialize<'de> for ComParamBool {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let mvb: Result<ComParamBool, String> = s.try_into();
        match mvb {
            Ok(value) => Ok(value),
            Err(e) => Err(serde::de::Error::custom(e)),
        }
    }
}

impl Serialize for ComParamBool {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let s = match self {
            ComParamBool::True => "true",
            ComParamBool::False => "false",
        };
        serializer.serialize_str(s)
    }
}

impl From<bool> for ComParamBool {
    fn from(b: bool) -> Self {
        if b {
            ComParamBool::True
        } else {
            ComParamBool::False
        }
    }
}

impl From<ComParamBool> for bool {
    fn from(mvb: ComParamBool) -> Self {
        match mvb {
            ComParamBool::True => true,
            ComParamBool::False => false,
        }
    }
}

impl schemars::JsonSchema for ComParamBool {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ComParamBool".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        serde_json::Map::from_iter([
            ("type".to_owned(), "string".into()),
            (
                "enum".to_owned(),
                serde_json::Value::Array(vec!["true".into(), "false".into()]),
            ),
        ])
        .into()
    }
}

/// A time com parameter in microseconds. Unlike `Duration` com parameters it
/// may be zero, e.g. an ISO-TP `STmin` of 0.
#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, schemars::JsonSchema)]
#[serde(transparent)]
pub struct ComParamMicros(pub u32);

/// Defines the default values for the Communication
/// parameters which are used in the UDS communication
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema)]
pub struct UdsComParams {
    // todo use this in #53
    /// Define Tester Present generation
    pub tester_present_retry_policy: ComParamConfig<ComParamBool>,

    // todo use this in #53
    /// Addressing mode for sending Tester Present
    /// Only relevant in case no function messages are sent
    pub tester_present_addr_mode: ComParamConfig<AddressingMode>,

    // todo use this in #53
    /// Define expectation for Tester Present responses
    pub tester_present_response_expected: ComParamConfig<ComParamBool>,

    // todo use this in #53
    /// Define condition for sending tester present
    /// When bus has been idle (Interval defined by `TesterPresentTime`)
    pub tester_present_send_type: ComParamConfig<TesterPresentSendType>,

    // todo use this in #53
    /// Message to be sent for tester present
    pub tester_present_message: ComParamConfig<Vec<u8>>,

    // todo use this in #53
    /// Expected positive response (if required)
    pub tester_present_exp_pos_resp: ComParamConfig<Vec<u8>>,

    // todo use this in #53
    /// Expected negative response (if required)
    /// A tester present error should be reported in the log, tester present s
    /// ending should be continued
    pub tester_present_exp_neg_resp: ComParamConfig<Vec<u8>>,

    /// Timing interval for tester present messages in us
    #[schemars(schema_with = "duration_param_schema")]
    pub tester_present_time: ComParamConfig<Duration>,

    /// Repetition of last request in case of timeout, transmission or receive error
    /// Only applies to application layer messages
    pub repeat_req_count_app: ComParamConfig<u32>,

    /// `RetryPolicy` in case of NRC 0x21 (busy repeat request)
    pub rc_21_retry_policy: ComParamConfig<RetryPolicy>,

    /// Time period the tester accepts for repeated NRC 0x21 (busy repeat request) and retries,
    /// while waiting for a positive response in uS
    #[schemars(schema_with = "duration_param_schema")]
    pub rc_21_completion_timeout: ComParamConfig<Duration>,

    /// Time between a NRC 0x21 (busy repeat request) and the retransmission of the same request
    #[schemars(schema_with = "duration_param_schema")]
    pub rc_21_repeat_request_time: ComParamConfig<Duration>,

    /// `RetryPolicy` in case of NRC 0x78 (response pending)
    pub rc_78_retry_policy: ComParamConfig<RetryPolicy>,

    /// Time period the tester accepts for repeated NRC 0x78 (response pending),
    /// and waits for a positive response
    #[schemars(schema_with = "duration_param_schema")]
    pub rc_78_completion_timeout: ComParamConfig<Duration>,

    /// Enhanced timeout after receiving a NRC 0x78 (response pending) to wait for the
    /// complete reception of the response message
    #[schemars(schema_with = "duration_param_schema")]
    pub rc_78_timeout: ComParamConfig<Duration>,

    /// `RetryPolicy` in case of NRC 0x94 (temporarily not available)
    pub rc_94_retry_policy: ComParamConfig<RetryPolicy>,

    /// Time period the tester accepts for repeated NRC 0x94 (temporarily not available),
    /// and waits for a positive response
    #[schemars(schema_with = "duration_param_schema")]
    pub rc_94_completion_timeout: ComParamConfig<Duration>,

    /// Time between a NRC 0x94 (temporarily not available)
    /// and the retransmission of the same request
    #[schemars(schema_with = "duration_param_schema")]
    pub rc_94_repeat_request_time: ComParamConfig<Duration>,

    /// Timeout after sending a successful request, for
    /// the complete reception of the response message
    #[schemars(schema_with = "duration_param_schema")]
    pub timeout_default: ComParamConfig<Duration>,
}

/// Defines the Communication parameters which are used in the `DoIP` communication
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema)]
pub struct DoipComParams {
    /// Logical address of a `DoIP` entity.
    /// In case of directly reachable `DoIP` entity it's equal to the
    /// `LogicalEcuAddress`, otherwise data will be sent via this address to the `LogicalEcuAddress`
    pub logical_gateway_address: ComParamConfig<u16>,

    /// Only the ID of this com param is needed right now
    pub logical_response_id_table_name: String,

    /// Logical/Physical address of the ECU
    pub logical_ecu_address: ComParamConfig<u16>,

    /// Functional address of the ECU
    pub logical_functional_address: ComParamConfig<u16>,

    /// Logical address of the tester
    pub logical_tester_address: ComParamConfig<u16>,

    // todo use this in #22
    /// Number of retries for specific NACKs
    /// The key must be a string, because parsing from toml requires keys to be strings,
    /// no other types are supported.
    pub nack_number_of_retries: ComParamConfig<HashMap<String, u32>>,

    // todo use this n #22
    /// Maximum time the tester waits for an ACK or NACK of the `DoIP` entity
    #[schemars(schema_with = "duration_param_schema")]
    pub diagnostic_ack_timeout: ComParamConfig<Duration>,

    // todo use this n #22
    /// Period between retries, after specific NACK conditions are encountered
    #[schemars(schema_with = "duration_param_schema")]
    pub retry_period: ComParamConfig<Duration>,

    /// Maximum time allowed for the ECUs routing activation
    #[schemars(schema_with = "duration_param_schema")]
    pub routing_activation_timeout: ComParamConfig<Duration>,

    /// Number of retries in case a transmission error,
    /// a reception error, or transport layer timeout is encountered
    pub repeat_request_count_transmission: ComParamConfig<u32>,

    /// Timeout after which a connection attempt should've been successful
    #[schemars(schema_with = "duration_param_schema")]
    pub connection_timeout: ComParamConfig<Duration>,

    /// Delay before attempting to reconnect
    #[schemars(schema_with = "duration_param_schema")]
    pub connection_retry_delay: ComParamConfig<Duration>,

    /// Attempts to retry connection before giving up
    pub connection_retry_attempts: ComParamConfig<u32>,
}

/// Defines the Communication parameters which are used in CAN bus communication
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema)]
pub struct CanComParams {
    /// Physical request CAN ID (tester -> ECU)
    pub physical_request_id: ComParamConfig<Option<u32>>,

    /// Physical response CAN ID (ECU -> tester)
    pub physical_response_id: ComParamConfig<Option<u32>>,

    /// Functional CAN ID for broadcast requests
    pub functional_id: ComParamConfig<Option<u32>>,

    /// Name of the COMPLEX com-param table carrying the per-ECU CAN
    /// addressing (ISO 22900/ODX `CP_UniqueRespIdTable`). Its sub-parameters
    /// are matched against the `name`s of the ID parameters above and take
    /// precedence over top-level scalar com-params of the same names.
    /// OEM databases using a different table name configure it here (mirrors
    /// `DoipComParams::logical_response_id_table_name`).
    pub unique_resp_id_table_name: String,

    /// Block size (`BS`) the tester sends in its ISO-TP Flow Control frames
    /// while it receives a segmented response (ISO 15765-2). `0` means no
    /// limit; values above 255 are treated as 255.
    pub block_size: ComParamConfig<u32>,

    /// Minimum separation time (`STmin`) in microseconds the tester sends in
    /// its ISO-TP Flow Control frames. Rounded up to the next value
    /// ISO 15765-2 can encode (100-900 us, or whole milliseconds up to
    /// 127 ms). A value above 127 ms cannot be encoded and fails the ECU load.
    pub st_min: ComParamConfig<ComParamMicros>,
}

/// Defines the Communication parameters which are used in K-Line communication
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema)]
pub struct KLineComParams {
    /// Physical request target address byte (tester -> ECU)
    pub physical_target_address: ComParamConfig<Option<u32>>,

    /// Functional request target address byte for broadcast requests
    pub functional_target_address: ComParamConfig<Option<u32>>,

    /// Source address byte of the tester
    pub tester_source_address: ComParamConfig<Option<u32>>,
}

/// Strategy for retrying after specific negative response codes.
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema, PartialEq)]
pub enum RetryPolicy {
    /// No retries; fail immediately on negative response.
    Disabled,
    /// Retry until the completion timeout expires.
    ContinueUntilTimeout,
    /// Retry indefinitely until a positive response is received.
    ContinueUnlimited,
}

/// UDS message addressing mode.
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema)]
pub enum AddressingMode {
    /// Physical (point-to-point) addressing targets a single ECU.
    Physical,
    /// Functional (broadcast) addressing targets all ECUs on the bus.
    Functional,
}

/// Trigger condition for sending tester present messages.
#[derive(Deserialize, Serialize, Clone, Debug, schemars::JsonSchema, PartialEq)]
pub enum TesterPresentSendType {
    /// Send tester present at fixed periodic intervals.
    FixedPeriod,
    /// Send tester present only when the bus has been idle.
    OnIdle,
}

/// Controls whether a com-parameter value is resolved from the MDD database
/// or forced from the configuration file.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Default, schemars::JsonSchema)]
pub enum ComParamPrecedence {
    /// Default: DB value wins if present, otherwise fall back to config default.
    #[default]
    Database,
    /// Config value is used unconditionally - DB lookup is skipped.
    Config,
}

// make this configurable?
impl TryFrom<String> for RetryPolicy {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let lc = value.to_lowercase();
        if lc.contains("timeout") {
            Ok(RetryPolicy::ContinueUntilTimeout)
        } else if lc.contains("unlimited") {
            Ok(RetryPolicy::ContinueUnlimited)
        } else {
            Err(format!("Invalid RetryPolicy '{value}'"))
        }
    }
}

impl TryFrom<String> for AddressingMode {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let lc = value.to_lowercase();
        if lc.contains("functional") {
            Ok(AddressingMode::Functional)
        } else if lc.contains("physical") {
            Ok(AddressingMode::Physical)
        } else {
            Err(format!("Invalid AddressingMode '{value}'"))
        }
    }
}

impl TryFrom<String> for TesterPresentSendType {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let lc = value.to_lowercase();
        if lc.contains("idle") {
            Ok(TesterPresentSendType::OnIdle)
        } else if lc.contains("fixed") {
            Ok(TesterPresentSendType::FixedPeriod)
        } else {
            Err(format!("Invalid TesterPresentMode '{value}'"))
        }
    }
}

impl Default for UdsComParams {
    fn default() -> Self {
        Self {
            tester_present_retry_policy: ComParamConfig {
                name: "CP_TesterPresentHandling".to_owned(),
                value: true.into(),
                precedence: ComParamPrecedence::Database,
            },
            tester_present_addr_mode: ComParamConfig {
                name: "CP_TesterPresentAddrMode".to_owned(),
                value: AddressingMode::Physical,
                precedence: ComParamPrecedence::Database,
            },
            tester_present_response_expected: ComParamConfig {
                name: "CP_TesterPresentReqResp".to_owned(),
                value: true.into(),
                precedence: ComParamPrecedence::Database,
            },
            tester_present_send_type: ComParamConfig {
                name: "CP_TesterPresentSendType".to_owned(),
                value: TesterPresentSendType::OnIdle,
                precedence: ComParamPrecedence::Database,
            },
            tester_present_message: ComParamConfig {
                name: "CP_TesterPresentMessage".to_owned(),
                value: vec![0x3E, 0x00],
                precedence: ComParamPrecedence::Database,
            },
            tester_present_exp_pos_resp: ComParamConfig {
                name: "CP_TesterPresentExpPosResp".to_owned(),
                value: vec![0x7E, 0x00],
                precedence: ComParamPrecedence::Database,
            },
            tester_present_exp_neg_resp: ComParamConfig {
                name: "CP_TesterPresentExpNegResp".to_owned(),
                value: vec![0x7F, 0x3E],
                precedence: ComParamPrecedence::Database,
            },
            tester_present_time: ComParamConfig {
                name: "CP_TesterPresentTime".to_owned(),
                value: Duration::from_secs(2),
                precedence: ComParamPrecedence::Database,
            },
            repeat_req_count_app: ComParamConfig {
                name: "CP_RepeatReqCountApp".to_owned(),
                value: 2,
                precedence: ComParamPrecedence::Database,
            },
            rc_21_retry_policy: ComParamConfig {
                name: "CP_RC21Handling".to_owned(),
                value: RetryPolicy::ContinueUntilTimeout,
                precedence: ComParamPrecedence::Database,
            },
            rc_21_completion_timeout: ComParamConfig {
                name: "CP_RC21CompletionTimeout".to_owned(),
                value: Duration::from_secs(25),
                precedence: ComParamPrecedence::Database,
            },
            rc_21_repeat_request_time: ComParamConfig {
                name: "CP_RC21RequestTime".to_owned(),
                value: Duration::from_millis(200),
                precedence: ComParamPrecedence::Database,
            },
            rc_78_retry_policy: ComParamConfig {
                name: "CP_RC78Handling".to_owned(),
                value: RetryPolicy::ContinueUntilTimeout,
                precedence: ComParamPrecedence::Database,
            },
            rc_78_completion_timeout: ComParamConfig {
                name: "CP_RC78CompletionTimeout".to_owned(),
                value: Duration::from_secs(25),
                precedence: ComParamPrecedence::Database,
            },
            rc_78_timeout: ComParamConfig {
                name: "CP_P6Star".to_owned(),
                value: Duration::from_secs(1),
                precedence: ComParamPrecedence::Database,
            },
            rc_94_retry_policy: ComParamConfig {
                name: "CP_RC94Handling".to_owned(),
                value: RetryPolicy::ContinueUntilTimeout,
                precedence: ComParamPrecedence::Database,
            },
            rc_94_completion_timeout: ComParamConfig {
                name: "CP_RC94CompletionTimeout".to_owned(),
                value: Duration::from_secs(25),
                precedence: ComParamPrecedence::Database,
            },
            rc_94_repeat_request_time: ComParamConfig {
                name: "CP_RC94RequestTime".to_owned(),
                value: Duration::from_millis(200),
                precedence: ComParamPrecedence::Database,
            },
            timeout_default: ComParamConfig {
                name: "CP_P6Max".to_owned(),
                value: Duration::from_secs(1),
                precedence: ComParamPrecedence::Database,
            },
        }
    }
}

impl Default for DoipComParams {
    fn default() -> Self {
        Self {
            logical_gateway_address: ComParamConfig {
                name: "CP_DoIPLogicalGatewayAddress".to_owned(),
                value: 0,
                precedence: ComParamPrecedence::Database,
            },
            logical_response_id_table_name: "CP_UniqueRespIdTable".to_owned(),
            logical_ecu_address: ComParamConfig {
                name: "CP_DoIPLogicalEcuAddress".to_owned(),
                value: 0,
                precedence: ComParamPrecedence::Database,
            },
            logical_functional_address: ComParamConfig {
                name: "CP_DoIPLogicalFunctionalAddress".to_owned(),
                value: 0,
                precedence: ComParamPrecedence::Database,
            },
            logical_tester_address: ComParamConfig {
                name: "CP_DoIPLogicalTesterAddress".to_owned(),
                value: 0,
                precedence: ComParamPrecedence::Database,
            },
            nack_number_of_retries: ComParamConfig {
                name: "CP_DoIPNumberOfRetries".to_owned(),
                value: [
                    ("0x03".to_owned(), 3), // Out of memory
                ]
                .into_iter()
                .collect(),
                precedence: ComParamPrecedence::Database,
            },
            diagnostic_ack_timeout: ComParamConfig {
                name: "CP_DoIPDiagnosticAckTimeout".to_owned(),
                value: Duration::from_secs(1),
                precedence: ComParamPrecedence::Database,
            },
            retry_period: ComParamConfig {
                name: "CP_DoIPRetryPeriod".to_owned(),
                value: Duration::from_millis(200),
                precedence: ComParamPrecedence::Database,
            },
            routing_activation_timeout: ComParamConfig {
                name: "CP_DoIPRoutingActivationTimeout".to_owned(),
                value: Duration::from_secs(30),
                precedence: ComParamPrecedence::Database,
            },
            repeat_request_count_transmission: ComParamConfig {
                name: "CP_RepeatReqCountTrans".to_owned(),
                value: 3,
                precedence: ComParamPrecedence::Database,
            },
            connection_timeout: ComParamConfig {
                name: "CP_DoIPConnectionTimeout".to_owned(),
                value: Duration::from_secs(30),
                precedence: ComParamPrecedence::Database,
            },
            connection_retry_delay: ComParamConfig {
                name: "CP_DoIPConnectionRetryDelay".to_owned(),
                value: Duration::from_secs(5),
                precedence: ComParamPrecedence::Database,
            },
            connection_retry_attempts: ComParamConfig {
                name: "CP_DoIPConnectionRetryAttempts".to_owned(),
                value: 100,
                precedence: ComParamPrecedence::Database,
            },
        }
    }
}

impl Default for CanComParams {
    fn default() -> Self {
        Self {
            physical_request_id: ComParamConfig {
                name: "CP_CanPhysReqId".to_owned(),
                value: None,
                precedence: ComParamPrecedence::Database,
            },
            physical_response_id: ComParamConfig {
                name: "CP_CanRespUSDTId".to_owned(), // USDT = User Specific Diagnostic Test
                value: None,
                precedence: ComParamPrecedence::Database,
            },
            functional_id: ComParamConfig {
                name: "CP_CanFuncReqId".to_owned(),
                value: None,
                precedence: ComParamPrecedence::Database,
            },
            unique_resp_id_table_name: "CP_UniqueRespIdTable".to_owned(),
            block_size: ComParamConfig {
                name: "CP_BlockSize".to_owned(),
                value: 0,
                precedence: ComParamPrecedence::Database,
            },
            st_min: ComParamConfig {
                name: "CP_STmin".to_owned(),
                value: ComParamMicros(0),
                precedence: ComParamPrecedence::Database,
            },
        }
    }
}

impl Default for KLineComParams {
    fn default() -> Self {
        Self {
            physical_target_address: ComParamConfig {
                name: "CP_PhysReqTargetAddr".to_owned(),
                value: None,
                precedence: ComParamPrecedence::Database,
            },
            functional_target_address: ComParamConfig {
                name: "CP_FuncReqTargetAddr".to_owned(),
                value: None,
                precedence: ComParamPrecedence::Database,
            },
            tester_source_address: ComParamConfig {
                name: "CP_TesterSourceAddress".to_owned(),
                value: None,
                precedence: ComParamPrecedence::Database,
            },
        }
    }
}

impl DeserializableCompParam for Option<u32> {
    fn parse_from_db(input: &str, _unit: Option<&Unit>) -> Result<Self, String> {
        crate::util::parse_u32_maybe_hex(input).map(Some)
    }
}

impl DeserializableCompParam for ComParamBool {
    fn parse_from_db(input: &str, _unit: Option<&Unit>) -> Result<Self, String> {
        ComParamBool::from_str(input)
    }
}

impl DeserializableCompParam for u32 {
    fn parse_from_db(input: &str, _unit: Option<&Unit>) -> Result<Self, String> {
        input.parse::<u32>().map_err(|e| format!("{e:?}"))
    }
}

impl DeserializableCompParam for u16 {
    fn parse_from_db(input: &str, _unit: Option<&Unit>) -> Result<Self, String> {
        input.parse::<u16>().map_err(|e| format!("{e:?}"))
    }
}

#[allow(
    clippy::implicit_hasher,
    reason = "type alias does not allow specifying hasher, we set the hasher globally."
)]
impl<T: DeserializeOwned> DeserializableCompParam for HashMap<String, T> {
    fn parse_from_db(input: &str, _unit: Option<&Unit>) -> Result<Self, String> {
        serde_json::from_str(input).map_err(|e| e.to_string())
    }

    fn parse_from_complex(complex: &ComplexComParamValue) -> Result<Self, String> {
        complex
            .iter()
            .map(|(key, value)| match value {
                ComParamValue::Simple(simple) => serde_json::from_str::<T>(&simple.value)
                    .map(|v| (key.clone(), v))
                    .map_err(|e| format!("Failed to parse value for '{key}': {e}")),
                ComParamValue::Complex(_) => {
                    Err(format!("Unexpected nested complex value for key '{key}'"))
                }
            })
            .collect()
    }
}

impl DeserializableCompParam for Vec<u8> {
    fn parse_from_db(input: &str, _unit: Option<&Unit>) -> Result<Self, String> {
        let r = serde_json::from_str(input).map_err(|e| e.to_string());
        if r.is_ok() {
            return r;
        }

        Ok(hex::decode(input).map_err(|e| format!("{e:?}"))?.clone())
    }
}

impl DeserializableCompParam for AddressingMode {
    fn parse_from_db(input: &str, _unit: Option<&Unit>) -> Result<Self, String> {
        AddressingMode::try_from(input.to_owned()).map_err(|e| e.clone())
    }
}

impl DeserializableCompParam for RetryPolicy {
    fn parse_from_db(input: &str, _unit: Option<&Unit>) -> Result<Self, String> {
        RetryPolicy::try_from(input.to_owned()).map_err(|e| e.clone())
    }
}

impl DeserializableCompParam for TesterPresentSendType {
    fn parse_from_db(input: &str, _unit: Option<&Unit>) -> Result<Self, String> {
        TesterPresentSendType::try_from(input.to_owned()).map_err(|e| e.clone())
    }
}

impl DeserializableCompParam for Duration {
    fn parse_from_db(input: &str, unit: Option<&Unit>) -> Result<Self, String> {
        let value = input
            .parse::<f64>()
            .map_err(|e| e.clone())
            .map_err(|e| e.to_string())?;
        if value <= 0.0 {
            return Err(format!("Invalid Duration '{value}'"));
        }

        let factor = unit
            .as_ref()
            .and_then(|u| u.factor_to_si_unit)
            .unwrap_or(0.000_001);
        // base unit would be seconds, but internally use microseconds for better precision
        let result = std::panic::catch_unwind(|| {
            #[allow(
                clippy::cast_possible_truncation,
                reason = "Value range validated above"
            )]
            #[allow(
                clippy::cast_sign_loss,
                reason = "Value is checked to be positive above"
            )]
            Duration::from_micros((value * factor * 1_000_000f64) as u64)
        });

        result.map_err(|_| "Unit conversion from micros failed".to_owned())
    }
}

impl DeserializableCompParam for ComParamMicros {
    fn parse_from_db(input: &str, unit: Option<&Unit>) -> Result<Self, String> {
        let value = input.trim().parse::<f64>().map_err(|e| e.to_string())?;
        // Without a unit the value is in microseconds, as for `Duration`.
        let factor = unit.and_then(|u| u.factor_to_si_unit).unwrap_or(0.000_001);
        let micros = value * factor * 1_000_000f64;
        if !micros.is_finite() || !(0.0..=f64::from(u32::MAX)).contains(&micros) {
            return Err(format!("Invalid time '{input}'"));
        }
        // Rounded up, never down: the value is a minimum (e.g. `STmin`), so a
        // positive value must not become 0. Rounding to whole nanoseconds
        // first keeps floating point noise of the unit conversion (e.g.
        // 20 ms = 20000.000000000004 us) from adding a microsecond.
        let rounded_up = ((micros * 1_000f64).round() / 1_000f64).ceil();
        let micros = if micros > 0.0 {
            rounded_up.max(1.0)
        } else {
            rounded_up
        };
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "Value range validated above"
        )]
        Ok(ComParamMicros(micros as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datatypes::ComParamSimpleValue;

    #[test]
    fn test_multi_value_bool() {
        let value = "\"Enabled\"";
        let result: ComParamBool = serde_json::from_str(value).unwrap();
        assert_eq!(result, ComParamBool::True);

        let value = "Disabled";
        let result = ComParamBool::from_str(value).unwrap();
        assert_eq!(result, ComParamBool::False);
    }

    #[test]
    fn comparam_precedence_defaults_to_database() {
        let json = r#"{"name": "CP_Test", "value": 42}"#;
        let config: ComParamConfig<u32> = serde_json::from_str(json).unwrap();
        assert_eq!(config.precedence, ComParamPrecedence::Database);
    }

    #[test]
    fn comparam_precedence_deserializes_config_variant() {
        let json = r#"{"name": "CP_Test", "value": 42, "precedence": "Config"}"#;
        let config: ComParamConfig<u32> = serde_json::from_str(json).unwrap();
        assert_eq!(config.precedence, ComParamPrecedence::Config);
    }

    #[test]
    fn comparam_precedence_serde_roundtrip() {
        for variant in [ComParamPrecedence::Database, ComParamPrecedence::Config] {
            let config = ComParamConfig {
                name: "CP_Test".to_owned(),
                value: 100u16,
                precedence: variant.clone(),
            };
            let serialized = serde_json::to_string(&config).unwrap();
            let deserialized: ComParamConfig<u16> = serde_json::from_str(&serialized).unwrap();
            assert_eq!(deserialized.precedence, variant);
            assert_eq!(deserialized.name, config.name);
            assert_eq!(deserialized.value, config.value);
        }
    }

    /// Regression guard: catches silent serialization drift of `ComParamConfig<Duration>`
    /// against `duration_param_schema` (e.g. dependency update, new toolchain).
    #[test]
    fn comparamconfig_duration_matches_schema() {
        let cfg = ComParamConfig {
            name: "CP_P2Max".to_owned(),
            value: Duration::from_millis(1500),
            precedence: ComParamPrecedence::Database,
        };

        let serialized = serde_json::to_value(&cfg).expect("serialization must not fail");

        let mut schema_gen = schemars::SchemaGenerator::default();
        let schema = serde_json::to_value(duration_param_schema(&mut schema_gen))
            .expect("schema must serialize");

        let required = schema
            .get("required")
            .and_then(|v| v.as_array())
            .expect("schema defines required");
        for field in required {
            let key = field.as_str().unwrap();
            assert!(
                serialized.get(key).is_some(),
                "required field '{key}' missing from serialized output"
            );
        }

        let name_value = serialized.get("name").expect("'name' field must exist");
        assert!(
            name_value.is_string(),
            "expected 'name' to serialize as string, got: {name_value}",
        );

        let value_obj = serialized
            .get("value")
            .and_then(|v| v.as_object())
            .expect("expected 'value' to serialize as object");

        let value_schema = schema
            .get("properties")
            .and_then(|v| v.get("value"))
            .expect("schema defines properties.value");
        let value_required = value_schema
            .get("required")
            .and_then(|v| v.as_array())
            .expect("schema defines required fields for value");
        for field in value_required {
            let key = field.as_str().unwrap();
            assert!(
                value_obj.contains_key(key),
                "required field 'value.{key}' missing from serialized output"
            );
        }

        let secs = value_obj["secs"].as_u64().expect("secs must be a u64");
        let nanos = value_obj["nanos"].as_u64().expect("nanos must be a u64");
        assert_eq!(secs, 1, "1500ms = 1s remainder");
        assert_eq!(nanos, 500_000_000, "1500ms remainder = 500_000_000ns");
        assert!(nanos <= 999_999_999, "nanos exceeds schema maximum");
    }

    fn construct_simple_comparam_value(value: &str) -> ComParamValue {
        ComParamValue::Simple(ComParamSimpleValue {
            value: value.to_owned(),
            unit: None,
        })
    }

    #[test]
    fn parse_from_complex_hashmap_extracts_simple_values() {
        let mut complex: ComplexComParamValue = HashMap::default();
        complex.insert("0x21".to_owned(), construct_simple_comparam_value("3"));
        complex.insert("0x22".to_owned(), construct_simple_comparam_value("5"));

        let result = HashMap::<String, u32>::parse_from_complex(&complex).unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result.get("0x21"), Some(&3));
        assert_eq!(result.get("0x22"), Some(&5));
    }

    #[test]
    fn parse_from_complex_hashmap_empty_map() {
        let complex: ComplexComParamValue = HashMap::default();
        let result = HashMap::<String, u32>::parse_from_complex(&complex).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn parse_from_complex_hashmap_rejects_unparseable_value() {
        let mut complex: ComplexComParamValue = HashMap::default();
        complex.insert(
            "0x21".to_owned(),
            construct_simple_comparam_value("not_a_number"),
        );

        let result = HashMap::<String, u32>::parse_from_complex(&complex);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("0x21"));
    }

    #[test]
    fn parse_from_complex_hashmap_rejects_nested_complex() {
        let mut inner: ComplexComParamValue = HashMap::default();
        inner.insert("nested".to_owned(), construct_simple_comparam_value("1"));

        let mut complex: ComplexComParamValue = HashMap::default();
        complex.insert("0x21".to_owned(), ComParamValue::Complex(inner));

        let result = HashMap::<String, u32>::parse_from_complex(&complex);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("0x21"));
    }

    #[test]
    fn parse_from_complex_unsupported_for_simple_types() {
        let complex: ComplexComParamValue = HashMap::default();
        assert!(u32::parse_from_complex(&complex).is_err());
        assert!(u16::parse_from_complex(&complex).is_err());
        assert!(Duration::parse_from_complex(&complex).is_err());
    }

    /// [[ test~can-isotp-flow-control-micros-com-param, Microsecond com-param accepts zero and honours the unit, test ]]
    #[test]
    fn micros_com_param_accepts_zero_and_honours_the_unit() {
        let millis = Unit {
            factor_to_si_unit: Some(0.001),
            offset_to_si_unit: None,
        };
        assert_eq!(
            ComParamMicros::parse_from_db("0", None),
            Ok(ComParamMicros(0))
        );
        assert_eq!(
            ComParamMicros::parse_from_db("20000", None),
            Ok(ComParamMicros(20_000))
        );
        assert_eq!(
            ComParamMicros::parse_from_db("20", Some(&millis)),
            Ok(ComParamMicros(20_000))
        );
        assert!(ComParamMicros::parse_from_db("-1", None).is_err());
        assert!(ComParamMicros::parse_from_db("fast", None).is_err());
        assert!(ComParamMicros::parse_from_db("NaN", None).is_err());
        assert!(ComParamMicros::parse_from_db("inf", None).is_err());
    }

    /// A positive time below one microsecond is rounded up, not down to 0,
    /// and unit conversion noise does not add a microsecond.
    ///
    /// [[ test~can-isotp-flow-control-micros-round-up, Microsecond com-param rounds positive values up, test ]]
    #[test]
    fn micros_com_param_rounds_positive_values_up() {
        let seconds = Unit {
            factor_to_si_unit: Some(1.0),
            offset_to_si_unit: None,
        };
        let millis = Unit {
            factor_to_si_unit: Some(0.001),
            offset_to_si_unit: None,
        };
        for (input, unit, micros) in [
            ("0.1", None, 1),
            ("0.000001", None, 1),
            ("0.0000001", Some(&seconds), 1),
            ("1.5", None, 2),
            ("0.0005", Some(&millis), 1),
            ("20", Some(&millis), 20_000),
            ("0.3", Some(&millis), 300),
            ("0.02", Some(&seconds), 20_000),
        ] {
            assert_eq!(
                ComParamMicros::parse_from_db(input, unit),
                Ok(ComParamMicros(micros)),
                "{input}"
            );
        }
    }
}
