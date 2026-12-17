// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of six node #115 first-party `risk` serde visitor FDEs:
//! - `0x3bde060` (666 B) and `0x3bde300` (666 B): `OutcomeTracker` `FieldVisitor::visit_str`
//! - `0x3bde5a0` (2,106 B): `SpotClearinghouse` `FieldVisitor::visit_bytes`
//! - `0x3bdede0` (618 B) and `0x3bdf050` (618 B): `SpotClearinghouse` `FieldVisitor::visit_str`
//! - `0x5b09390` (25 B): `LogData` `Expected::expecting`
#![forbid(unsafe_code)]

use std::fmt;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotField {
    Meta = 0,
    UserStates = 1,
    DailyExchangeScaledAndRawVlms = 2,
    TokenToGenesis = 3,
    TokenToMaxSupply = 4,
    TokenFeesCollected = 5,
    NativeToken = 6,
    SpotDustingOptedOutUsers = 7,
    EvmTransferEscrows = 8,
    Eec = 9,
    Eebl = 10,
    TokenToPendingEvmContract = 11,
    Pmr = 12,
    Soh = 13,
    Ignore = 14,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeField {
    Nou = 0,
    Nqu = 1,
    Fs = 2,
    L = 3,
    Ndo = 4,
    Mut = 5,
    Uoa = 6,
    Mdo = 7,
    Mdod = 8,
    Mnd = 9,
    Mao = 10,
    Mnao = 11,
    Mnaq = 12,
    Den = 13,
    Tem = 14,
    Dts = 15,
    Utd = 16,
    Tto = 17,
    Otq = 18,
    Ots = 19,
    Qts = 20,
    Ignore = 21,
}

/// Stand-in 9-variant byte-tagged error matching `rmp_serde::decode::Error` niche layout (`Ok` = 9).
#[allow(dead_code)]
#[derive(Debug, PartialEq, Eq)]
pub enum RmpErr {
    V0([u8; 24]),
    V1(u8),
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
}

/// Stand-in 24-byte error matching `serde_json::Error` `Result` tag layout (`Ok` = 0).
#[allow(dead_code)]
#[derive(Debug, PartialEq, Eq)]
pub struct JsonErr(pub [u64; 3]);

#[inline(never)]
pub fn spot_visit_str_json(_s: (), value: &str) -> Result<SpotField, JsonErr> {
    match value {
        "meta" => Ok(SpotField::Meta),
        "user_states" => Ok(SpotField::UserStates),
        "daily_exchange_scaled_and_raw_vlms" => Ok(SpotField::DailyExchangeScaledAndRawVlms),
        "token_to_genesis" => Ok(SpotField::TokenToGenesis),
        "token_to_max_supply" => Ok(SpotField::TokenToMaxSupply),
        "token_fees_collected" => Ok(SpotField::TokenFeesCollected),
        "native_token" => Ok(SpotField::NativeToken),
        "spot_dusting_opted_out_users" => Ok(SpotField::SpotDustingOptedOutUsers),
        "evm_transfer_escrows" => Ok(SpotField::EvmTransferEscrows),
        "eec" => Ok(SpotField::Eec),
        "eebl" => Ok(SpotField::Eebl),
        "token_to_pending_evm_contract" => Ok(SpotField::TokenToPendingEvmContract),
        "pmr" => Ok(SpotField::Pmr),
        "soh" => Ok(SpotField::Soh),
        _ => Ok(SpotField::Ignore),
    }
}

#[inline(never)]
pub fn spot_visit_str_rmp(_s: (), value: &str) -> Result<SpotField, RmpErr> {
    match value {
        "meta" => Ok(SpotField::Meta),
        "user_states" => Ok(SpotField::UserStates),
        "daily_exchange_scaled_and_raw_vlms" => Ok(SpotField::DailyExchangeScaledAndRawVlms),
        "token_to_genesis" => Ok(SpotField::TokenToGenesis),
        "token_to_max_supply" => Ok(SpotField::TokenToMaxSupply),
        "token_fees_collected" => Ok(SpotField::TokenFeesCollected),
        "native_token" => Ok(SpotField::NativeToken),
        "spot_dusting_opted_out_users" => Ok(SpotField::SpotDustingOptedOutUsers),
        "evm_transfer_escrows" => Ok(SpotField::EvmTransferEscrows),
        "eec" => Ok(SpotField::Eec),
        "eebl" => Ok(SpotField::Eebl),
        "token_to_pending_evm_contract" => Ok(SpotField::TokenToPendingEvmContract),
        "pmr" => Ok(SpotField::Pmr),
        "soh" => Ok(SpotField::Soh),
        _ => Ok(SpotField::Ignore),
    }
}

#[inline(never)]
pub fn spot_visit_bytes_rmp(_s: (), value: &[u8]) -> Result<SpotField, RmpErr> {
    match value {
        b"meta" => Ok(SpotField::Meta),
        b"user_states" => Ok(SpotField::UserStates),
        b"daily_exchange_scaled_and_raw_vlms" => Ok(SpotField::DailyExchangeScaledAndRawVlms),
        b"token_to_genesis" => Ok(SpotField::TokenToGenesis),
        b"token_to_max_supply" => Ok(SpotField::TokenToMaxSupply),
        b"token_fees_collected" => Ok(SpotField::TokenFeesCollected),
        b"native_token" => Ok(SpotField::NativeToken),
        b"spot_dusting_opted_out_users" => Ok(SpotField::SpotDustingOptedOutUsers),
        b"evm_transfer_escrows" => Ok(SpotField::EvmTransferEscrows),
        b"eec" => Ok(SpotField::Eec),
        b"eebl" => Ok(SpotField::Eebl),
        b"token_to_pending_evm_contract" => Ok(SpotField::TokenToPendingEvmContract),
        b"pmr" => Ok(SpotField::Pmr),
        b"soh" => Ok(SpotField::Soh),
        _ => Ok(SpotField::Ignore),
    }
}

#[inline(never)]
pub fn outcome_visit_str_rmp(_s: (), value: &str) -> Result<OutcomeField, RmpErr> {
    match value {
        "nou" => Ok(OutcomeField::Nou),
        "nqu" => Ok(OutcomeField::Nqu),
        "fs" => Ok(OutcomeField::Fs),
        "l" => Ok(OutcomeField::L),
        "ndo" => Ok(OutcomeField::Ndo),
        "mut" => Ok(OutcomeField::Mut),
        "uoa" => Ok(OutcomeField::Uoa),
        "mdo" => Ok(OutcomeField::Mdo),
        "mdod" => Ok(OutcomeField::Mdod),
        "mnd" => Ok(OutcomeField::Mnd),
        "mao" => Ok(OutcomeField::Mao),
        "mnao" => Ok(OutcomeField::Mnao),
        "mnaq" => Ok(OutcomeField::Mnaq),
        "den" => Ok(OutcomeField::Den),
        "tem" => Ok(OutcomeField::Tem),
        "dts" => Ok(OutcomeField::Dts),
        "utd" => Ok(OutcomeField::Utd),
        "tto" => Ok(OutcomeField::Tto),
        "otq" => Ok(OutcomeField::Otq),
        "ots" => Ok(OutcomeField::Ots),
        "qts" => Ok(OutcomeField::Qts),
        _ => Ok(OutcomeField::Ignore),
    }
}

#[inline(never)]
pub fn outcome_visit_str_json(_s: (), value: &str) -> Result<OutcomeField, JsonErr> {
    match value {
        "nou" => Ok(OutcomeField::Nou),
        "nqu" => Ok(OutcomeField::Nqu),
        "fs" => Ok(OutcomeField::Fs),
        "l" => Ok(OutcomeField::L),
        "ndo" => Ok(OutcomeField::Ndo),
        "mut" => Ok(OutcomeField::Mut),
        "uoa" => Ok(OutcomeField::Uoa),
        "mdo" => Ok(OutcomeField::Mdo),
        "mdod" => Ok(OutcomeField::Mdod),
        "mnd" => Ok(OutcomeField::Mnd),
        "mao" => Ok(OutcomeField::Mao),
        "mnao" => Ok(OutcomeField::Mnao),
        "mnaq" => Ok(OutcomeField::Mnaq),
        "den" => Ok(OutcomeField::Den),
        "tem" => Ok(OutcomeField::Tem),
        "dts" => Ok(OutcomeField::Dts),
        "utd" => Ok(OutcomeField::Utd),
        "tto" => Ok(OutcomeField::Tto),
        "otq" => Ok(OutcomeField::Otq),
        "ots" => Ok(OutcomeField::Ots),
        "qts" => Ok(OutcomeField::Qts),
        _ => Ok(OutcomeField::Ignore),
    }
}

#[inline(never)]
pub fn log_data_expecting(_s: &(), f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "struct LogData")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spot_visitors_match_all_14_fields_and_ignore() {
        let cases = [
            ("meta", SpotField::Meta),
            ("user_states", SpotField::UserStates),
            ("daily_exchange_scaled_and_raw_vlms", SpotField::DailyExchangeScaledAndRawVlms),
            ("token_to_genesis", SpotField::TokenToGenesis),
            ("token_to_max_supply", SpotField::TokenToMaxSupply),
            ("token_fees_collected", SpotField::TokenFeesCollected),
            ("native_token", SpotField::NativeToken),
            ("spot_dusting_opted_out_users", SpotField::SpotDustingOptedOutUsers),
            ("evm_transfer_escrows", SpotField::EvmTransferEscrows),
            ("eec", SpotField::Eec),
            ("eebl", SpotField::Eebl),
            ("token_to_pending_evm_contract", SpotField::TokenToPendingEvmContract),
            ("pmr", SpotField::Pmr),
            ("soh", SpotField::Soh),
            ("unknown_field", SpotField::Ignore),
            ("", SpotField::Ignore),
        ];
        for (name, want) in cases {
            assert_eq!(spot_visit_str_json((), name), Ok(want));
            assert_eq!(spot_visit_str_rmp((), name), Ok(want));
            assert_eq!(spot_visit_bytes_rmp((), name.as_bytes()), Ok(want));
        }
    }

    #[test]
    fn outcome_visitors_match_all_21_fields_and_ignore() {
        let cases = [
            ("nou", OutcomeField::Nou),
            ("nqu", OutcomeField::Nqu),
            ("fs", OutcomeField::Fs),
            ("l", OutcomeField::L),
            ("ndo", OutcomeField::Ndo),
            ("mut", OutcomeField::Mut),
            ("uoa", OutcomeField::Uoa),
            ("mdo", OutcomeField::Mdo),
            ("mdod", OutcomeField::Mdod),
            ("mnd", OutcomeField::Mnd),
            ("mao", OutcomeField::Mao),
            ("mnao", OutcomeField::Mnao),
            ("mnaq", OutcomeField::Mnaq),
            ("den", OutcomeField::Den),
            ("tem", OutcomeField::Tem),
            ("dts", OutcomeField::Dts),
            ("utd", OutcomeField::Utd),
            ("tto", OutcomeField::Tto),
            ("otq", OutcomeField::Otq),
            ("ots", OutcomeField::Ots),
            ("qts", OutcomeField::Qts),
            ("unknown", OutcomeField::Ignore),
        ];
        for (name, want) in cases {
            assert_eq!(outcome_visit_str_rmp((), name), Ok(want));
            assert_eq!(outcome_visit_str_json((), name), Ok(want));
        }
    }

    #[test]
    fn log_data_expecting_writes_expected_label() {
        struct Helper;
        impl fmt::Display for Helper {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                log_data_expecting(&(), f)
            }
        }
        assert_eq!(format!("{Helper}"), "struct LogData");
    }
}
