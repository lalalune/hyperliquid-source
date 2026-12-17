//! Structs whose JSON reader is at the address in the module name.
//! Names, aliases, field order and defaults are those of #115.
//! `Read` fields and numbered `V` variants are stand-ins.
use crate::stand_ins::*;
use serde::Deserialize;
use std::num::*;

pub mod at_3fdede0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct EvmUserState {
        #[serde(default)] pub g: u64,
        #[serde(default)] pub t: usize,
        #[serde(default)] pub b: bool,
        #[serde(default)] pub T: Time,
    }
}
pub mod at_3fdf7c0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Point {
        #[serde(default)] pub o: Option<u64>,
        pub p: Read<NonZeroValue, 0x3f0fac0>,
    }
}
pub mod at_3fe1dc0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct LiquidationCounters {
        #[serde(default)] pub t: usize,
        #[serde(default)] pub s: usize,
        #[serde(default)] pub c: usize,
        #[serde(default)] pub u: usize,
        #[serde(default)] pub l: usize,
    }
}
pub mod at_3fe47b0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TwapTrigger {
        #[serde(default)] pub a: bool,
        pub p: Read<NonZeroValue, 0x3f0fac0>,
    }
}
pub mod at_3fe6960 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct CWithdrawal {
        pub user: New<Hash<20>>,
        pub wei: Read<u64, 0x434eb30>,
    }
}
pub mod at_3ff0460 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct FinishedDeposit {
        #[serde(alias = "user")] pub u: New<Hash<20>>,
        #[serde(alias = "usd")] pub s: u64,
        #[serde(alias = "time")] pub t: Time,
    }
}
pub mod at_3ff2540 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserState {
        #[serde(default)] pub b: Read<u64, 0x434eb30>,
        #[serde(default)] pub l: Option<Time>,
    }
}
pub mod at_3ff2cc0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ParentVaultState {
        pub mptc: Read<u64, 0x46a8910>,
        pub ptc: Read<u64, 0x46a8910>,
    }
}
pub mod at_3ff4870 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct OracleSnapshot {
        pub pxs2: Read<Vec<[u8; 96]>, 0x3fc9b30>,
    }
}
pub mod at_3ff6740 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MmFees {
        pub maker_fraction_cutoff: f64,
        pub add: f64,
    }
}
pub mod at_3ffee60 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TokenSpec {
        pub name: New<String>,
        pub szDecimals: u8,
        pub weiDecimals: u8,
    }
}
pub mod at_3fffa50 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Delegation {
        #[serde(alias = "locked_until")] pub t: Time,
        #[serde(alias = "wei")] pub w: Read<u64, 0x434eb30>,
    }
}
pub mod at_40002b0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserAndNonce {
        #[serde(alias = "user")] pub u: New<Hash<20>>,
        #[serde(alias = "nonce")] pub n: u64,
    }
}
pub mod at_4004180 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct CValidatorStake {
        #[serde(default, alias = "effective")] pub e: Read<u64, 0x434eb30>,
        #[serde(default, alias = "target")] pub t: Read<u64, 0x434eb30>,
    }
}
pub mod at_4012050 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct PriorityGasPaid {
        #[serde(default)] pub w: Read<u64, 0x434eb30>,
        #[serde(default)] pub u: Read<u64, 0x46a8f20>,
        #[serde(default)] pub C: Read<u64, 0x46a9b40>,
        #[serde(default)] pub P: Read<u64, 0x46a9b40>,
    }
}
pub mod at_4012ab0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct RawMarginTier {
        pub lowerBound: u64,
        pub maxLeverage: New<NonZeroU8>,
    }
}
pub mod at_40132b0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct LevelSummary {
        pub s: Read<u64, 0x4216900>,
        pub n: usize,
    }
}
pub mod at_4020700 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct RawRateCurve {
        pub min_rate: New<String>,
        pub max_rate: New<String>,
        pub kink_rate: New<String>,
        pub kink_utilization: New<String>,
    }
}
pub mod at_40252f0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MakeQuorumState {
        pub t: Time,
    }
}
pub mod at_4027ad0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct StakeDiscount {
        #[serde(alias = "boms_staked", alias = "bps_of_max_supply_staked")] pub boms: New<f64>,
        pub discount: New<f64>,
    }
}
pub mod at_402c950 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Ownership {
        #[serde(alias = "fraction")] pub f: f64,
        #[serde(alias = "basis")] pub b: Read<u64, 0x46a6d80>,
    }
}
pub mod at_403b210 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct EvmContract {
        pub address: New<Hash<20>>,
        pub evm_extra_wei_decimals: i8,
    }
}
pub mod at_403bcf0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct DepositVoteStats {
        #[serde(default)] pub ms: Option<Time>,
        #[serde(default)] pub nv: u64,
        #[serde(default)] pub ne: u64,
    }
}
pub mod at_403c5b0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserTokenLegState {
        #[serde(default, alias = "basis")] pub b: Read<u64, 0x434eb30>,
        #[serde(default, alias = "share")] pub s: Read<u64, 0x369cc10>,
    }
}
pub mod at_403eab0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct DestinationAndUsd {
        pub destination: New<Hash<20>>,
        pub usd: u64,
    }
}
pub mod at_40485a0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TwapTrigger {
        #[serde(default)] pub a: bool,
        pub p: Read<NonZeroValue, 0x3f0f350>,
    }
}
pub mod at_4049cb0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ValidatorHardPolicy {
        pub q: f64,
        pub i: f64,
    }
}
pub mod at_404cb30 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ReferralState {
        #[serde(default, alias = "time_referred")] pub t: Time,
    }
}
pub mod at_4053540 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserAndUsd {
        pub user: New<Hash<20>>,
        pub usd: u64,
    }
}
pub mod at_405b0e0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserTokenState {
        #[serde(default)] pub V: u64,
        #[serde(default)] pub U: Read<u64, 0x434eb30>,
        #[serde(default)] pub C: Read<u64, 0x434eb30>,
        #[serde(default)] pub r: Read<u64, 0x434eb30>,
        #[serde(default)] pub F: Read<u64, 0x434eb30>,
        #[serde(default)] pub T: Read<u64, 0x434eb30>,
    }
}
pub mod at_4060780 {
    use super::*;
    #[derive(Deserialize)]
    pub struct BucketLimits {
        #[serde(default)] pub n: usize,
        pub m: NonZeroU64,
    }
}
pub mod at_4060ee0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct Hip3Limits {
        pub total_oi_cap2: u64,
        pub oi_sz_cap_per_perp: u64,
        pub max_transfer_ntl2: u64,
        pub max_under_initial_margin_transfer_ntl2: u64,
        pub daily_px_range: NonZeroU64,
        pub max_n_users_with_positions: usize,
    }
}
pub mod at_4064170 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Aqav2DailyInterestRecord {
        pub s: Read<u64, 0x434eb30>,
        pub r: f64,
        pub i: Read<u64, 0x434eb30>,
        pub a: bool,
    }
}
pub mod at_4072e60 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct CumFunding {
        #[serde(default, alias = "all_time")] pub a: Read<u64, 0x46a7a50>,
        #[serde(default, alias = "since_open")] pub o: Read<u64, 0x46a7a50>,
        #[serde(default, alias = "since_change")] pub c: Read<u64, 0x46a7a50>,
    }
}
pub mod at_4073c50 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct PriorityKey {
        pub r: New<u32>,
        pub o: New<u64>,
    }
}
pub mod at_40758a0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ScheduledCancel {
        #[serde(default)] pub t: Option<Time>,
        #[serde(default)] pub n: usize,
    }
}
pub mod at_4075fc0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct BucketCounter {
        #[serde(default)] pub n: usize,
        #[serde(default)] pub t: Time,
    }
}
pub mod at_40766d0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct EpochDelegation {
        #[serde(alias = "current")] pub c: Read<u64, 0x434eb30>,
        #[serde(alias = "lazy_min")] pub m: Read<u64, 0x434eb30>,
        #[serde(alias = "lazy_epoch_round")] pub e: u64,
    }
}
pub mod at_4082710 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct DeterministicEma {
        pub num: f64,
        pub denom: f64,
        pub decay_duration: Duration,
        pub last_sample_time: Option<Time>,
        pub n_samples: usize,
    }
}
pub mod at_4083f90 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TwapHeapKey {
        pub next_slice_time: Time,
        pub user: New<Hash<20>>,
        pub twap_id: u64,
    }
}
pub mod at_40898f0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ErrDurGuard {
        pub err_duration: Duration,
        pub first_err_time: Option<Time>,
        pub last_err_time: Option<Time>,
    }
}
pub mod at_408a3d0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TotalWithdrawal {
        pub wei: Read<u64, 0x434eb30>,
        pub n: usize,
    }
}
pub mod at_408bb50 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct AddCrossScaledVlm {
        #[serde(default)] pub a: u64,
        #[serde(default)] pub c: u64,
    }
}
pub mod at_408f330 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserBalance {
        #[serde(default)] pub t: Read<u64, 0x434eb30>,
        #[serde(default)] pub h: Read<u64, 0x434eb30>,
        #[serde(default)] pub e: Read<u64, 0x46a8200>,
    }
}
pub mod at_40993a0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct SettledQuestionSpec {
        pub N: String,
        pub D: String,
        pub u: usize,
        pub o: Read<Tree, 0x3fbe720>,
    }
}
pub mod at_40a1400 {
    use super::*;
    #[derive(Deserialize)]
    pub struct BucketGuard {
        pub last_bucket: u64,
        pub bucket_millis: NonZeroU64,
    }
}
pub mod at_40a1c60 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct LatestValue {
        pub t: Time,
        pub v: Read<NonZeroValue, 0x3f0f350>,
    }
}
pub mod at_40b14f0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct PublisherVisorVersionReport {
        pub version: Option<Hash<20>>,
        pub time: Time,
    }
}
pub mod at_40b36e0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Hip3ApprovedUserState {
        #[serde(default)] pub r: bool,
        #[serde(default)] pub b: bool,
    }
}
pub mod at_40c0970 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ScaledAndRawVlm {
        #[serde(default)] pub s: u64,
        #[serde(default)] pub r: u64,
    }
}
pub mod at_40c29c0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct LevelSummary {
        pub s: Read<u64, 0x4217050>,
        pub n: usize,
    }
}
pub mod at_40e35e0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct MarginTierSerde {
        pub lower_bound: Read<u64, 0x46a6d80>,
        pub max_leverage: New<NonZeroU8>,
        pub maintenance_deduction: Read<u64, 0x46a6d80>,
    }
}
pub mod at_40f6cb0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct DelayedActionId {
        pub height: u64,
        pub tx_index: usize,
    }
}
pub mod at_40fb430 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct PriorityRateDelayParams {
        pub d: Duration,
        pub D: Duration,
        pub r: f64,
        #[serde(default)] pub b: Option<f64>,
        #[serde(default)] pub a: bool,
        #[serde(default)] pub A: Option<f64>,
    }
}
pub mod at_4101270 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct PriorityDequeEntry {
        pub t: Time,
        pub k: at_4073c50::PriorityKey,
    }
}
pub mod at_4102670 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MainAgent {
        #[serde(default, alias = "validUntil")] pub v: Option<Time>,
        #[serde(alias = "address")] pub a: New<Hash<20>>,
    }
}
pub mod at_41046b0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Hardfork {
        pub version: u64,
        pub round: u64,
    }
}
pub mod at_410d5f0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct CValidatorState {
        pub register_time: Time,
        pub last_signer_change_time: Time,
        pub delegations_blocked: bool,
    }
}
pub mod at_410e000 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ReserveAccumulator {
        pub spot: usize,
        pub order_ntl: Read<u64, 0x46a7390>,
        pub max_px: f64,
        pub ema: at_4082710::DeterministicEma,
    }
}
pub mod at_4111ac0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct GasAuction {
        pub bucket_guard: New<at_40a1400::BucketGuard>,
        pub start_gas_wei: Read<u64, 0x434eb30>,
        pub end_gas_wei: Option<Read<u64, 0x434eb30>>,
        pub token: usize,
        pub initial_gas_to_last_auction_gas_ratio: NonZeroU64,
        pub min_gas: Read<u64, 0x434eb30>,
    }
}
pub mod at_4116e60 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct RetiredSigner {
        pub validator: New<Hash<20>>,
        pub last_epoch_round: u64,
    }
}
pub mod at_411ac80 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct GossipPriorityParams {
        pub gm: u64,
    }
}

#[derive(Deserialize)]
pub enum Leverage {
    #[serde(skip)] V0(u32),
    /// Variant 1, read at 0x3fa6100.
    Isolated {
        #[serde(alias = "leverage")] l: New<NonZeroU32>,
        #[serde(alias = "raw_usd")] u: Read<u64, 0x46a7a50>,
    },
}

#[derive(Deserialize)]
pub enum SetUsdcRouting {
    #[serde(skip)] V0,
    /// Variant 1, read at 0x3fb2b50.
    PreferCctp {
        i: u64,
        a: u64,
    },
}

#[derive(Deserialize)]
pub enum UsdcRouting {
    #[serde(skip)] V0,
    /// Variant 1, read at 0x3f8fb30.
    PreferCctp {
        i: Read<u64, 0x46a8910>,
        a: Read<u64, 0x46a8910>,
    },
}

#[derive(Deserialize)]
pub enum VoteGlobalAction {
    #[serde(skip)] V0(Tag, [u64; 29]), #[serde(skip)] V1, #[serde(skip)] V2, #[serde(skip)] V3,
    #[serde(skip)] V4(Owned<4>), #[serde(skip)] V5, #[serde(skip)] V6, #[serde(skip)] V7,
    #[serde(skip)] V8, #[serde(skip)] V9, #[serde(skip)] V10, #[serde(skip)] V11, #[serde(skip)] V12,
    #[serde(skip)] V13(Owned<6>), #[serde(skip)] V14, #[serde(skip)] V15, #[serde(skip)] V16,
    #[serde(skip)] V17, #[serde(skip)] V18, #[serde(skip)] V19, #[serde(skip)] V20, #[serde(skip)] V21,
    #[serde(skip)] V22(Owned<1>), #[serde(skip)] V23, #[serde(skip)] V24, #[serde(skip)] V25,
    #[serde(skip)] V26, #[serde(skip)] V27, #[serde(skip)] V28, #[serde(skip)] V29, #[serde(skip)] V30,
    #[serde(skip)] V31(Owned<3>), #[serde(skip)] V32, #[serde(skip)] V33, #[serde(skip)] V34,
    #[serde(skip)] V35, #[serde(skip)] V36, #[serde(skip)] V37, #[serde(skip)] V38, #[serde(skip)] V39,
    #[serde(skip)] V40(Owned<5>), #[serde(skip)] V41, #[serde(skip)] V42, #[serde(skip)] V43,
    #[serde(skip)] V44, #[serde(skip)] V45, #[serde(skip)] V46, #[serde(skip)] V47, #[serde(skip)] V48,
    #[serde(skip)] V49(Owned<0>), #[serde(skip)] V50, #[serde(skip)] V51, #[serde(skip)] V52,
    /// Variant 53, read at 0x3f94980.
    HaltPerpTrading {
        a: New<u32>,
        i: bool,
    },
    #[serde(skip)] V54, #[serde(skip)] V55, #[serde(skip)] V56, #[serde(skip)] V57,
    /// Variant 58, read at 0x3fa9c30.
    ModifyCStakingPeriods {
        s: Option<NonZeroU64>,
        j: Option<NonZeroU64>,
    },
    #[serde(skip)] V59, #[serde(skip)] V60, #[serde(skip)] V61,
    /// Variant 62, read at 0x3f99e90.
    SetReserveAccumulator {
        o: u64,
        d: New<String>,
        m: New<String>,
    },
    /// Variant 63, read at 0x3fb14a0.
    UnjailSigner {
        s: New<Hash<20>>,
    },
    #[serde(skip)] V64, #[serde(skip)] V65, #[serde(skip)] V66, #[serde(skip)] V67(Owned<4>),
    #[serde(skip)] V68, #[serde(skip)] V69, #[serde(skip)] V70, #[serde(skip)] V71, #[serde(skip)] V72,
    #[serde(skip)] V73, #[serde(skip)] V74,
    /// Variant 75, read at 0x3fb3cc0.
    SetEvmBlockDuration {
        i: bool,
        s: NonZeroU64,
    },
    /// Variant 76, read at 0x3fb58f0.
    SetEvmPrecompileEnabled {
        a: New<Hash<20>>,
        e: bool,
    },
    #[serde(skip)] V77, #[serde(skip)] V78, #[serde(skip)] V79, #[serde(skip)] V80, #[serde(skip)] V81,
    #[serde(skip)] V82, #[serde(skip)] V83,
    /// Variant 84, read at 0x3fab570.
    SetPerpDexTransferLimits {
        d: Option<String>,
        t: u64,
        u: u64,
    },
    /// Variant 85, read at 0x3fa0d70.
    SetPerpDexOpenInterestSzCapPerPerp {
        d: Option<String>,
        o: u64,
    },
    /// Variant 86, read at 0x3fa18b0.
    SetPerpDexOpenInterestCap {
        d: Option<String>,
        o: u64,
    },
    /// Variant 87, read at 0x3f90bd0.
    SetPerpDexDailyPxRange {
        d: Option<String>,
        r: NonZeroU64,
    },
    /// Variant 88, read at 0x3f8e530.
    SetPerpDexMaxNUsersWithPositions {
        d: Option<String>,
        m: usize,
    },
    #[serde(skip)] V89, #[serde(skip)] V90, #[serde(skip)] V91,
    /// Variant 92, read at 0x3f8f070.
    SetCoreWriterActionEnabled {
        v: u8,
        a: u64,
        e: bool,
    },
    #[serde(skip)] V93, #[serde(skip)] V94(Owned<3>), #[serde(skip)] V95, #[serde(skip)] V96,
    #[serde(skip)] V97, #[serde(skip)] V98, #[serde(skip)] V99, #[serde(skip)] V100,
    /// Variant 101, read at 0x3fb0c20.
    SetOutcomeFeeScale {
        scale: New<String>,
    },
    #[serde(skip)] V102, #[serde(skip)] V103(Owned<5>), #[serde(skip)] V104, #[serde(skip)] V105,
    #[serde(skip)] V106, #[serde(skip)] V107, #[serde(skip)] V108, #[serde(skip)] V109,
    #[serde(skip)] V110, #[serde(skip)] V111, #[serde(skip)] V112(Owned<0>), #[serde(skip)] V113,
    #[serde(skip)] V114, #[serde(skip)] V115, #[serde(skip)] V116,
    /// Variant 117, read at 0x3f9ad70.
    SetL1HashAdditionalRequirements {
        t: New<String>,
    },
    /// Variant 118, read at 0x3fa8ad0.
    SetFinishedDepositVotePruneDuration {
        t: New<String>,
    },
    #[serde(skip)] V119, #[serde(skip)] V120, #[serde(skip)] V121(Owned<2>), #[serde(skip)] V122,
    #[serde(skip)] V123, #[serde(skip)] V124, #[serde(skip)] V125, #[serde(skip)] V126,
    #[serde(skip)] V127, #[serde(skip)] V128, #[serde(skip)] V129, #[serde(skip)] V130(Owned<4>),
    #[serde(skip)] V131, #[serde(skip)] V132, #[serde(skip)] V133,
}

crate::capture::readers! {
    Leverage;
    SetUsdcRouting;
    UsdcRouting;
    VoteGlobalAction;
    at_3fdede0::EvmUserState;
    at_3fdf7c0::Point;
    at_3fe1dc0::LiquidationCounters;
    at_3fe47b0::TwapTrigger;
    at_3fe6960::CWithdrawal;
    at_3ff0460::FinishedDeposit;
    at_3ff2540::UserState;
    at_3ff2cc0::ParentVaultState;
    at_3ff4870::OracleSnapshot;
    at_3ff6740::MmFees;
    at_3ffee60::TokenSpec;
    at_3fffa50::Delegation;
    at_40002b0::UserAndNonce;
    at_4004180::CValidatorStake;
    at_4012050::PriorityGasPaid;
    at_4012ab0::RawMarginTier;
    at_40132b0::LevelSummary;
    at_4020700::RawRateCurve;
    at_40252f0::MakeQuorumState;
    at_4027ad0::StakeDiscount;
    at_402c950::Ownership;
    at_403b210::EvmContract;
    at_403bcf0::DepositVoteStats;
    at_403c5b0::UserTokenLegState;
    at_403eab0::DestinationAndUsd;
    at_40485a0::TwapTrigger;
    at_4049cb0::ValidatorHardPolicy;
    at_404cb30::ReferralState;
    at_4053540::UserAndUsd;
    at_405b0e0::UserTokenState;
    at_4060780::BucketLimits;
    at_4060ee0::Hip3Limits;
    at_4064170::Aqav2DailyInterestRecord;
    at_4072e60::CumFunding;
    at_4073c50::PriorityKey;
    at_40758a0::ScheduledCancel;
    at_4075fc0::BucketCounter;
    at_40766d0::EpochDelegation;
    at_4082710::DeterministicEma;
    at_4083f90::TwapHeapKey;
    at_40898f0::ErrDurGuard;
    at_408a3d0::TotalWithdrawal;
    at_408bb50::AddCrossScaledVlm;
    at_408f330::UserBalance;
    at_40993a0::SettledQuestionSpec;
    at_40a1400::BucketGuard;
    at_40a1c60::LatestValue;
    at_40b14f0::PublisherVisorVersionReport;
    at_40b36e0::Hip3ApprovedUserState;
    at_40c0970::ScaledAndRawVlm;
    at_40c29c0::LevelSummary;
    at_40e35e0::MarginTierSerde;
    at_40f6cb0::DelayedActionId;
    at_40fb430::PriorityRateDelayParams;
    at_4101270::PriorityDequeEntry;
    at_4102670::MainAgent;
    at_41046b0::Hardfork;
    at_410d5f0::CValidatorState;
    at_410e000::ReserveAccumulator;
    at_4111ac0::GasAuction;
    at_4116e60::RetiredSigner;
    at_411ac80::GossipPriorityParams;
}
