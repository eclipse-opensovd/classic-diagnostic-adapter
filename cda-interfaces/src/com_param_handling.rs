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

use std::time::Duration;

use crate::{
    HashMap,
    datatypes::{AddressingMode, RetryPolicy, TesterPresentSendType},
};

pub trait UdsComParams: Send + Sync + 'static {
    #[must_use]
    fn tester_present_retry_policy(&self) -> bool;
    #[must_use]
    fn tester_present_addr_mode(self) -> AddressingMode;
    #[must_use]
    fn tester_present_response_expected(&self) -> bool;
    #[must_use]
    fn tester_present_send_type(self) -> TesterPresentSendType;
    #[must_use]
    fn tester_present_message(&self) -> Vec<u8>;
    #[must_use]
    fn tester_present_exp_pos_resp(self) -> Vec<u8>;
    #[must_use]
    fn tester_present_exp_neg_resp(self) -> Vec<u8>;
    #[must_use]
    fn tester_present_time(&self) -> Duration;
    #[must_use]
    fn repeat_req_count_app(&self) -> u32;
    #[must_use]
    fn rc_21_retry_policy(&self) -> RetryPolicy;
    #[must_use]
    fn rc_21_completion_timeout(&self) -> Duration;
    #[must_use]
    fn rc_21_repeat_request_time(&self) -> Duration;
    #[must_use]
    fn rc_78_retry_policy(&self) -> RetryPolicy;
    #[must_use]
    fn rc_78_completion_timeout(&self) -> Duration;
    #[must_use]
    fn rc_78_timeout(&self) -> Duration;
    #[must_use]
    fn rc_94_retry_policy(&self) -> RetryPolicy;
    #[must_use]
    fn rc_94_completion_timeout(&self) -> Duration;
    #[must_use]
    fn rc_94_repeat_request_time(&self) -> Duration;
    #[must_use]
    fn timeout_default(&self) -> Duration;
}

pub trait DoipComParams: Send + Sync + 'static {
    #[must_use]
    fn nack_number_of_retries(&self) -> &HashMap<u8, u32>;
    #[must_use]
    fn diagnostic_ack_timeout(&self) -> Duration;
    #[must_use]
    fn retry_period(&self) -> Duration;
    #[must_use]
    fn routing_activation_timeout(&self) -> Duration;
    #[must_use]
    fn repeat_request_count_transmission(&self) -> u32;
    #[must_use]
    fn connection_timeout(&self) -> Duration;
    #[must_use]
    fn connection_retry_delay(&self) -> Duration;
    #[must_use]
    fn connection_retry_attempts(&self) -> u32;
}

/// Provider for CAN-specific communication parameters from MDD.
pub trait CanComParamProvider: Send + Sync + 'static {
    /// Physical request/response CAN ID pair for addressing this ECU.
    /// `None` when the ECU has no CAN addressing (e.g. a pure `DoIP` ECU);
    /// when `Some`, both IDs are present and range-validated.
    #[must_use]
    fn can_ids(&self) -> Option<crate::CanIds>;

    /// Functional CAN ID for broadcast requests
    #[must_use]
    fn can_functional_id(&self) -> Option<crate::CanId>;

    /// ISO-TP flow control values the tester sends while it receives a
    /// segmented response from this ECU.
    #[must_use]
    fn can_flow_control(&self) -> CanFlowControl;
}

/// ISO-TP flow control values (ISO 15765-2) the tester sends in its Flow
/// Control frames while it receives a segmented response. When the tester
/// sends a segmented request, it follows the Flow Control frames of the ECU
/// instead.
///
/// The default (block size 0, `STmin` 0) lets the ECU send all consecutive
/// frames without pause.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanFlowControl {
    /// Block size (`BS`): number of consecutive frames the ECU may send before
    /// it waits for the next Flow Control frame. `0` means no limit.
    pub block_size: u8,
    /// Minimum separation time (`STmin`) between consecutive frames, in the
    /// ISO 15765-2 encoding: `0x00`-`0x7F` = 0-127 ms, `0xF1`-`0xF9` =
    /// 100-900 us.
    pub st_min: u8,
}

impl CanFlowControl {
    /// Largest separation time in microseconds an ISO 15765-2 `STmin` byte
    /// can encode (`0x7F` = 127 ms).
    pub const MAX_ST_MIN_MICROS: u32 = 127_000;

    /// Encodes a separation time in microseconds as an ISO 15765-2 `STmin`
    /// byte. Values the encoding cannot represent are rounded up to the next
    /// representable value, as `STmin` is a minimum.
    ///
    /// Returns `None` above [`Self::MAX_ST_MIN_MICROS`]: no byte paces the ECU
    /// at least that slowly, so the value cannot be used.
    #[must_use]
    pub fn st_min_from_micros(micros: u32) -> Option<u8> {
        match micros {
            0 => Some(0x00),
            // 100-900 us in steps of 100 us: 0xF1-0xF9.
            1..=900 => u8::try_from(micros.div_ceil(100))
                .ok()
                .map(|hundreds| 0xF0 | hundreds),
            // Whole milliseconds: 0x01-0x7F.
            901..=Self::MAX_ST_MIN_MICROS => u8::try_from(micros.div_ceil(1000)).ok(),
            _ => None,
        }
    }
}

/// K-Line addressing of an ECU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KLineAddressing {
    /// Physical request target address of the ECU.
    pub target: u8,
    /// Functional request target address for broadcast requests, if any.
    pub functional: Option<u8>,
    /// Source address of the tester.
    pub tester: u8,
}

/// Provider for K-Line (ISO 14230 / ISO 9141-2) communication parameters from MDD.
///
/// The values are resolved by com-param short name from whichever protocol is
/// selected for the ECU, without checking the protocol type. A `Some` value
/// therefore does not mean that the ECU uses K-Line: whether it does is
/// decided from the configuration or the protocol.
pub trait KLineComParamProvider: Send + Sync + 'static {
    /// K-Line addressing of this ECU. `None` unless the physical target and
    /// the tester address are present and fit in one byte.
    #[must_use]
    fn kline_addressing(&self) -> Option<KLineAddressing>;
}

#[cfg(test)]
mod tests {
    use super::CanFlowControl;

    /// [[ test~can-isotp-flow-control-stmin-encoding, `STmin` is encoded as in ISO 15765-2, test ]]
    #[test]
    fn st_min_is_encoded_as_in_iso_15765_2() {
        for (micros, encoded) in [
            (0, 0x00),
            (100, 0xF1),
            (500, 0xF5),
            (900, 0xF9),
            (1_000, 0x01),
            (20_000, 0x14),
            (127_000, 0x7F),
        ] {
            assert_eq!(
                CanFlowControl::st_min_from_micros(micros),
                Some(encoded),
                "{micros} us"
            );
        }
    }

    /// [[ test~can-isotp-flow-control-stmin-rounding, `STmin` is rounded up to the next encodable value, test ]]
    #[test]
    fn st_min_rounds_up_to_the_next_representable_value() {
        for (micros, encoded) in [
            (1, 0xF1),
            (150, 0xF2),
            (901, 0x01),
            (1_001, 0x02),
            (126_001, 0x7F),
        ] {
            assert_eq!(
                CanFlowControl::st_min_from_micros(micros),
                Some(encoded),
                "{micros} us"
            );
        }
    }

    /// A separation time above 127 ms has no encoding that paces the ECU at
    /// least that slowly; it is not weakened to 127 ms.
    ///
    /// [[ test~can-isotp-flow-control-stmin-above-maximum, `STmin` above 127 ms is not encoded, test ]]
    #[test]
    fn st_min_above_the_maximum_is_not_encoded() {
        assert_eq!(
            CanFlowControl::st_min_from_micros(CanFlowControl::MAX_ST_MIN_MICROS),
            Some(0x7F)
        );
        for micros in [CanFlowControl::MAX_ST_MIN_MICROS + 1, 200_000, u32::MAX] {
            assert_eq!(
                CanFlowControl::st_min_from_micros(micros),
                None,
                "{micros} us"
            );
        }
    }
}
