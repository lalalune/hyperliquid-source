// SPDX-License-Identifier: MIT
//! Node #115 serde field visitors: each maps a map key to a field index. Keys, aliases and order were recovered
//! from the target functions; the bodies are the match that serde derives. Aliases share an arm.
#![forbid(unsafe_code)]

/// Nine variants as in rmp_serde::decode::Error, so that Ok is tag 9.
#[allow(dead_code)]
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
/// No spare values, so that Ok is tag 0, as with serde_json::Error.
pub struct JsonErr(pub [u64; 3]);

/// `Clearinghouse`
pub mod clearinghouse {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Meta = 0,
        UserStates = 1,
        Oracle = 2,
        TotalNetDeposit = 3,
        TotalNonBridgeDeposit = 4,
        PerformAutoDeleveraging = 5,
        AdlShortfallRemaining = 6,
        Bridge2WithdrawFee = 7,
        DailyExchangeScaledAndRawVlms = 8,
        HaltedAssets = 9,
        OverrideMaxSignedDistancesFromOracle = 10,
        MaxWithdrawLeverage = 11,
        LastSetGlobalTime = 12,
        Lnsgt = 13,
        UsdcNtlScale = 14,
        IsolatedExternal = 15,
        IsolatedOracle = 16,
        Moh = 17,
        Znfn = 18,
        Ignore = 19,
    }
    #[inline(never)]
    pub fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"meta" => Ok(Field::Meta),
            b"user_states" => Ok(Field::UserStates),
            b"oracle" => Ok(Field::Oracle),
            b"total_net_deposit" => Ok(Field::TotalNetDeposit),
            b"total_non_bridge_deposit" => Ok(Field::TotalNonBridgeDeposit),
            b"perform_auto_deleveraging" => Ok(Field::PerformAutoDeleveraging),
            b"adl_shortfall_remaining" => Ok(Field::AdlShortfallRemaining),
            b"bridge2_withdraw_fee" => Ok(Field::Bridge2WithdrawFee),
            b"daily_exchange_scaled_and_raw_vlms" => Ok(Field::DailyExchangeScaledAndRawVlms),
            b"halted_assets" => Ok(Field::HaltedAssets),
            b"override_max_signed_distances_from_oracle" => {
                Ok(Field::OverrideMaxSignedDistancesFromOracle)
            }
            b"max_withdraw_leverage" => Ok(Field::MaxWithdrawLeverage),
            b"last_set_global_time" => Ok(Field::LastSetGlobalTime),
            b"lnsgt" => Ok(Field::Lnsgt),
            b"usdc_ntl_scale" => Ok(Field::UsdcNtlScale),
            b"isolated_external" => Ok(Field::IsolatedExternal),
            b"isolated_oracle" => Ok(Field::IsolatedOracle),
            b"moh" => Ok(Field::Moh),
            b"znfn" => Ok(Field::Znfn),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn visit_str_json(_v: (), key: &str) -> Result<Field, JsonErr> {
        match key {
            "meta" => Ok(Field::Meta),
            "user_states" => Ok(Field::UserStates),
            "oracle" => Ok(Field::Oracle),
            "total_net_deposit" => Ok(Field::TotalNetDeposit),
            "total_non_bridge_deposit" => Ok(Field::TotalNonBridgeDeposit),
            "perform_auto_deleveraging" => Ok(Field::PerformAutoDeleveraging),
            "adl_shortfall_remaining" => Ok(Field::AdlShortfallRemaining),
            "bridge2_withdraw_fee" => Ok(Field::Bridge2WithdrawFee),
            "daily_exchange_scaled_and_raw_vlms" => Ok(Field::DailyExchangeScaledAndRawVlms),
            "halted_assets" => Ok(Field::HaltedAssets),
            "override_max_signed_distances_from_oracle" => {
                Ok(Field::OverrideMaxSignedDistancesFromOracle)
            }
            "max_withdraw_leverage" => Ok(Field::MaxWithdrawLeverage),
            "last_set_global_time" => Ok(Field::LastSetGlobalTime),
            "lnsgt" => Ok(Field::Lnsgt),
            "usdc_ntl_scale" => Ok(Field::UsdcNtlScale),
            "isolated_external" => Ok(Field::IsolatedExternal),
            "isolated_oracle" => Ok(Field::IsolatedOracle),
            "moh" => Ok(Field::Moh),
            "znfn" => Ok(Field::Znfn),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn visit_str_rmp(_v: (), key: &str) -> Result<Field, RmpErr> {
        match key {
            "meta" => Ok(Field::Meta),
            "user_states" => Ok(Field::UserStates),
            "oracle" => Ok(Field::Oracle),
            "total_net_deposit" => Ok(Field::TotalNetDeposit),
            "total_non_bridge_deposit" => Ok(Field::TotalNonBridgeDeposit),
            "perform_auto_deleveraging" => Ok(Field::PerformAutoDeleveraging),
            "adl_shortfall_remaining" => Ok(Field::AdlShortfallRemaining),
            "bridge2_withdraw_fee" => Ok(Field::Bridge2WithdrawFee),
            "daily_exchange_scaled_and_raw_vlms" => Ok(Field::DailyExchangeScaledAndRawVlms),
            "halted_assets" => Ok(Field::HaltedAssets),
            "override_max_signed_distances_from_oracle" => {
                Ok(Field::OverrideMaxSignedDistancesFromOracle)
            }
            "max_withdraw_leverage" => Ok(Field::MaxWithdrawLeverage),
            "last_set_global_time" => Ok(Field::LastSetGlobalTime),
            "lnsgt" => Ok(Field::Lnsgt),
            "usdc_ntl_scale" => Ok(Field::UsdcNtlScale),
            "isolated_external" => Ok(Field::IsolatedExternal),
            "isolated_oracle" => Ok(Field::IsolatedOracle),
            "moh" => Ok(Field::Moh),
            "znfn" => Ok(Field::Znfn),
            _ => Ok(Field::Ignore),
        }
    }
}

/// `UserStates`
pub mod user_states {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        UserToState = 0,
        UsersWithPositions = 1,
        CheckAllUsersForLiquidatables = 2,
        AssetToOi = 3,
        OpenOrderTracker = 4,
        Ar = 5,
        Ignore = 6,
    }
    #[inline(never)]
    pub fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"user_to_state" => Ok(Field::UserToState),
            b"users_with_positions" => Ok(Field::UsersWithPositions),
            b"check_all_users_for_liquidatables" => Ok(Field::CheckAllUsersForLiquidatables),
            b"asset_to_oi" | b"asset_to_oi_szi" => Ok(Field::AssetToOi),
            b"open_order_tracker" => Ok(Field::OpenOrderTracker),
            b"ar" => Ok(Field::Ar),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn visit_str_json(_v: (), key: &str) -> Result<Field, JsonErr> {
        match key {
            "user_to_state" => Ok(Field::UserToState),
            "users_with_positions" => Ok(Field::UsersWithPositions),
            "check_all_users_for_liquidatables" => Ok(Field::CheckAllUsersForLiquidatables),
            "asset_to_oi" | "asset_to_oi_szi" => Ok(Field::AssetToOi),
            "open_order_tracker" => Ok(Field::OpenOrderTracker),
            "ar" => Ok(Field::Ar),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn visit_str_rmp(_v: (), key: &str) -> Result<Field, RmpErr> {
        match key {
            "user_to_state" => Ok(Field::UserToState),
            "users_with_positions" => Ok(Field::UsersWithPositions),
            "check_all_users_for_liquidatables" => Ok(Field::CheckAllUsersForLiquidatables),
            "asset_to_oi" | "asset_to_oi_szi" => Ok(Field::AssetToOi),
            "open_order_tracker" => Ok(Field::OpenOrderTracker),
            "ar" => Ok(Field::Ar),
            _ => Ok(Field::Ignore),
        }
    }
}

/// `Locus`
pub mod locus {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Ctx = 0,
        Cls = 1,
        Scl = 2,
        Ftr = 3,
        Ust = 4,
        Chn = 5,
        Pdl = 6,
        UaR = 7,
        Blp = 8,
        Qus = 9,
        Ctr = 10,
        Uac = 11,
        Vlt = 12,
        Hcm = 13,
        Pmu = 14,
        Msc = 15,
        Ignore = 16,
    }
    #[inline(never)]
    pub fn visit_str_json(_v: (), key: &str) -> Result<Field, JsonErr> {
        match key {
            "ctx" => Ok(Field::Ctx),
            "cls" => Ok(Field::Cls),
            "scl" => Ok(Field::Scl),
            "ftr" => Ok(Field::Ftr),
            "ust" => Ok(Field::Ust),
            "chn" => Ok(Field::Chn),
            "pdl" => Ok(Field::Pdl),
            "uaR" => Ok(Field::UaR),
            "blp" => Ok(Field::Blp),
            "qus" => Ok(Field::Qus),
            "ctr" => Ok(Field::Ctr),
            "uac" => Ok(Field::Uac),
            "vlt" => Ok(Field::Vlt),
            "hcm" => Ok(Field::Hcm),
            "pmu" => Ok(Field::Pmu),
            "msc" => Ok(Field::Msc),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn visit_str_rmp(_v: (), key: &str) -> Result<Field, RmpErr> {
        match key {
            "ctx" => Ok(Field::Ctx),
            "cls" => Ok(Field::Cls),
            "scl" => Ok(Field::Scl),
            "ftr" => Ok(Field::Ftr),
            "ust" => Ok(Field::Ust),
            "chn" => Ok(Field::Chn),
            "pdl" => Ok(Field::Pdl),
            "uaR" => Ok(Field::UaR),
            "blp" => Ok(Field::Blp),
            "qus" => Ok(Field::Qus),
            "ctr" => Ok(Field::Ctr),
            "uac" => Ok(Field::Uac),
            "vlt" => Ok(Field::Vlt),
            "hcm" => Ok(Field::Hcm),
            "pmu" => Ok(Field::Pmu),
            "msc" => Ok(Field::Msc),
            _ => Ok(Field::Ignore),
        }
    }
}

/// `ExchangeMisc`
pub mod exchange_misc {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Uta = 0,
        Mou = 1,
        Sgd = 2,
        Sog = 3,
        Tde = 4,
        Tce = 5,
        I = 6,
        Mtpt = 7,
        Pmc = 8,
        Sre = 9,
        Vpv = 10,
        Aci = 11,
        Ignore = 12,
    }
    #[inline(never)]
    pub fn visit_str_json(_v: (), key: &str) -> Result<Field, JsonErr> {
        match key {
            "uta" => Ok(Field::Uta),
            "mou" => Ok(Field::Mou),
            "sgd" => Ok(Field::Sgd),
            "sog" => Ok(Field::Sog),
            "tde" => Ok(Field::Tde),
            "tce" => Ok(Field::Tce),
            "i" => Ok(Field::I),
            "mtpt" => Ok(Field::Mtpt),
            "pmc" => Ok(Field::Pmc),
            "sre" => Ok(Field::Sre),
            "vpv" => Ok(Field::Vpv),
            "aci" => Ok(Field::Aci),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn visit_str_rmp(_v: (), key: &str) -> Result<Field, RmpErr> {
        match key {
            "uta" => Ok(Field::Uta),
            "mou" => Ok(Field::Mou),
            "sgd" => Ok(Field::Sgd),
            "sog" => Ok(Field::Sog),
            "tde" => Ok(Field::Tde),
            "tce" => Ok(Field::Tce),
            "i" => Ok(Field::I),
            "mtpt" => Ok(Field::Mtpt),
            "pmc" => Ok(Field::Pmc),
            "sre" => Ok(Field::Sre),
            "vpv" => Ok(Field::Vpv),
            "aci" => Ok(Field::Aci),
            _ => Ok(Field::Ignore),
        }
    }
}

/// `HashSignatureTracker`
pub mod hash_signature_tracker {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Tracker = 0,
        Qrs = 1,
        HighestQuorumHeight = 2,
        Htm = 3,
        Adu = 4,
        H = 5,
        Ignore = 6,
    }
    #[inline(never)]
    pub fn visit_str_json(_v: (), key: &str) -> Result<Field, JsonErr> {
        match key {
            "tracker" => Ok(Field::Tracker),
            "qrs" | "quorum_l1_hashes" => Ok(Field::Qrs),
            "highest_quorum_height" => Ok(Field::HighestQuorumHeight),
            "htm" => Ok(Field::Htm),
            "adu" => Ok(Field::Adu),
            "h" => Ok(Field::H),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn visit_str_rmp(_v: (), key: &str) -> Result<Field, RmpErr> {
        match key {
            "tracker" => Ok(Field::Tracker),
            "qrs" | "quorum_l1_hashes" => Ok(Field::Qrs),
            "highest_quorum_height" => Ok(Field::HighestQuorumHeight),
            "htm" => Ok(Field::Htm),
            "adu" => Ok(Field::Adu),
            "h" => Ok(Field::H),
            _ => Ok(Field::Ignore),
        }
    }
}

/// `Oracle`
pub mod oracle {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Pxs2 = 0,
        ErrDurGuard = 1,
        R = 2,
        Msoe = 3,
        Lmpe = 4,
        Psro = 5,
        Pmpo = 6,
        Pmep = 7,
        Mpcg = 8,
        Ignore = 9,
    }
    #[inline(never)]
    pub fn visit_str_json(_v: (), key: &str) -> Result<Field, JsonErr> {
        match key {
            "pxs2" => Ok(Field::Pxs2),
            "err_dur_guard" => Ok(Field::ErrDurGuard),
            "r" | "ror" => Ok(Field::R),
            "msoe" => Ok(Field::Msoe),
            "lmpe" => Ok(Field::Lmpe),
            "psro" => Ok(Field::Psro),
            "pmpo" => Ok(Field::Pmpo),
            "pmep" => Ok(Field::Pmep),
            "mpcg" => Ok(Field::Mpcg),
            _ => Ok(Field::Ignore),
        }
    }
    #[inline(never)]
    pub fn visit_str_rmp(_v: (), key: &str) -> Result<Field, RmpErr> {
        match key {
            "pxs2" => Ok(Field::Pxs2),
            "err_dur_guard" => Ok(Field::ErrDurGuard),
            "r" | "ror" => Ok(Field::R),
            "msoe" => Ok(Field::Msoe),
            "lmpe" => Ok(Field::Lmpe),
            "psro" => Ok(Field::Psro),
            "pmpo" => Ok(Field::Pmpo),
            "pmep" => Ok(Field::Pmep),
            "mpcg" => Ok(Field::Mpcg),
            _ => Ok(Field::Ignore),
        }
    }
}

/// `SpotMeta`
pub mod spot_meta {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        SpotInfos = 0,
        TokenInfos = 1,
        TokenIdToToken = 2,
        CanonicalTokens2 = 3,
        AllowDuplicateTokenNames = 4,
        TokenToApproxUsdcPxs = 5,
        LiquidBaseTokens = 6,
        TokenNameToCanonicalDeployer = 7,
        TokenToFirstTimeEnabledAsQuote = 8,
        LiquidQuoteTokens = 9,
        QuoteTokenToStatus = 10,
        Outr = 11,
        Ta2 = 12,
        Dtl = 13,
        Ignore = 14,
    }
    #[inline(never)]
    pub fn visit_str_json(_v: (), key: &str) -> Result<Field, JsonErr> {
        match key {
            "spot_infos" => Ok(Field::SpotInfos),
            "token_infos" => Ok(Field::TokenInfos),
            "token_id_to_token" => Ok(Field::TokenIdToToken),
            "canonical_tokens2" => Ok(Field::CanonicalTokens2),
            "allow_duplicate_token_names" => Ok(Field::AllowDuplicateTokenNames),
            "token_to_approx_usdc_pxs" => Ok(Field::TokenToApproxUsdcPxs),
            "liquid_base_tokens" => Ok(Field::LiquidBaseTokens),
            "token_name_to_canonical_deployer" => Ok(Field::TokenNameToCanonicalDeployer),
            "token_to_first_time_enabled_as_quote" => Ok(Field::TokenToFirstTimeEnabledAsQuote),
            "liquid_quote_tokens" => Ok(Field::LiquidQuoteTokens),
            "quote_token_to_status" => Ok(Field::QuoteTokenToStatus),
            "outr" => Ok(Field::Outr),
            "ta2" => Ok(Field::Ta2),
            "dtl" => Ok(Field::Dtl),
            _ => Ok(Field::Ignore),
        }
    }
}

/// `EvmRpcConfig`
pub mod evm_rpc_config {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        MaxConcurrentExpensiveCalls = 0,
        ExpensiveCallTimeLimit = 1,
        MaxConcurrentGetLogsCalls = 2,
        GetLogsTimeLimit = 3,
        Ignore = 4,
    }
    #[inline(never)]
    pub fn visit_bytes_rmp(_v: (), key: &[u8]) -> Result<Field, RmpErr> {
        match key {
            b"max_concurrent_expensive_calls" => Ok(Field::MaxConcurrentExpensiveCalls),
            b"expensive_call_time_limit" => Ok(Field::ExpensiveCallTimeLimit),
            b"max_concurrent_get_logs_calls" => Ok(Field::MaxConcurrentGetLogsCalls),
            b"get_logs_time_limit" => Ok(Field::GetLogsTimeLimit),
            _ => Ok(Field::Ignore),
        }
    }
}

/// `BlockOverrides`
pub mod block_overrides {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        BlockNumber = 0,
        Difficulty = 1,
        Time = 2,
        GasLimit = 3,
        Coinbase = 4,
        PrevRandao = 5,
        BaseFee = 6,
        BlobBaseFee = 7,
        BeaconRoot = 8,
        BlockHash = 9,
        Ignore = 10,
    }
    #[inline(never)]
    pub fn visit_str_json(_v: (), key: &str) -> Result<Field, JsonErr> {
        match key {
            "blockNumber" | "number" => Ok(Field::BlockNumber),
            "difficulty" => Ok(Field::Difficulty),
            "time" | "timestamp" => Ok(Field::Time),
            "gasLimit" => Ok(Field::GasLimit),
            "coinbase" | "feeRecipient" => Ok(Field::Coinbase),
            "prevRandao" | "random" => Ok(Field::PrevRandao),
            "baseFee" | "baseFeePerGas" => Ok(Field::BaseFee),
            "blobBaseFee" => Ok(Field::BlobBaseFee),
            "beaconRoot" | "parentBeaconBlockRoot" => Ok(Field::BeaconRoot),
            "blockHash" => Ok(Field::BlockHash),
            _ => Ok(Field::Ignore),
        }
    }
}

/// `Aqav2TokenInfo`
pub mod aqav2_token_info {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        Tes = 0,
        Trs = 1,
        Tea = 2,
        Erc = 3,
        Ie = 4,
        Wo = 5,
        Ts = 6,
        H = 7,
        Ignore = 8,
    }
    #[inline(never)]
    pub fn visit_str_json(_v: (), key: &str) -> Result<Field, JsonErr> {
        match key {
            "tes" => Ok(Field::Tes),
            "trs" => Ok(Field::Trs),
            "tea" => Ok(Field::Tea),
            "erc" => Ok(Field::Erc),
            "ie" => Ok(Field::Ie),
            "wo" => Ok(Field::Wo),
            "ts" => Ok(Field::Ts),
            "h" => Ok(Field::H),
            _ => Ok(Field::Ignore),
        }
    }
}

/// `HotfixArgs`
pub mod hotfix_args {
    use super::*;
    #[repr(u8)]
    pub enum Field {
        I = 0,
        Sh = 1,
        Eh = 2,
        Rc = 3,
        Sl = 4,
        El = 5,
        Nf = 6,
        Ignore = 7,
    }
    #[inline(never)]
    pub fn visit_str_json(_v: (), key: &str) -> Result<Field, JsonErr> {
        match key {
            "i" => Ok(Field::I),
            "sh" => Ok(Field::Sh),
            "eh" => Ok(Field::Eh),
            "rc" => Ok(Field::Rc),
            "sl" => Ok(Field::Sl),
            "el" => Ok(Field::El),
            "nf" => Ok(Field::Nf),
            _ => Ok(Field::Ignore),
        }
    }
}
