//! Structs whose JSON reader is at the address in the module name.
//! Names, aliases, field order and defaults are those of #115.
//! `Read` fields and numbered `V` variants are stand-ins.
use crate::stand_ins::*;
use serde::Deserialize;
use std::num::*;

pub mod at_1e4a6d0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct PriorityDequeEntry {
        pub t: Time,
        pub k: at_1ea7390::PriorityKey,
    }
}
pub mod at_1e4d380 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct CWithdrawal {
        pub user: New<Hash<20>>,
        pub wei: Read<u64, 0x26fd6c0>,
    }
}
pub mod at_1e51aa0 {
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
pub mod at_1e58fa0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MultiSigTracker {
        pub user_to_multi_sig_signers: Read<TreeMap<Dropped<56>>, 0x2d7ac80>,
    }
}
pub mod at_1e5d0e0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct LatestValue {
        pub t: Time,
        pub v: Read<NonZeroValue, 0x269c7a0>,
    }
}
pub mod at_1e5d850 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct DelayedActionId {
        pub height: u64,
        pub tx_index: usize,
    }
}
pub mod at_1e6e3c0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ParamsObject {
        pub hash: Read<[u8; 32], 0x298e150>,
    }
}
pub mod at_1e722f0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct BucketLimits {
        #[serde(default)] pub n: usize,
        pub m: NonZeroU64,
    }
}
pub mod at_1e73300 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Point {
        #[serde(default)] pub o: Option<u64>,
        pub p: Read<NonZeroValue, 0x269c160>,
    }
}
pub mod at_1e73a40 {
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
pub mod at_1e74760 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ParamsObject {
        pub hash: Read<[u8; 32], 0x298e150>,
    }
}
pub mod at_1e74e80 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct EpochDelegation {
        #[serde(alias = "current")] pub c: Read<u64, 0x26fd6c0>,
        #[serde(alias = "lazy_min")] pub m: Read<u64, 0x26fd6c0>,
        #[serde(alias = "lazy_epoch_round")] pub e: u64,
    }
}
pub mod at_1e848c0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Mempool {
        pub address_to_txs: Read<InlineMap<Dropped<47>>, 0x2d83c40>,
        pub len: usize,
    }
}
pub mod at_1e889a0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct RawRateCurve {
        pub min_rate: New<String>,
        pub max_rate: New<String>,
        pub kink_rate: New<String>,
        pub kink_utilization: New<String>,
    }
}
pub mod at_1e95410 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TwapTrigger {
        #[serde(default)] pub a: bool,
        pub p: Read<NonZeroValue, 0x269c160>,
    }
}
pub mod at_1e9aec0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserState {
        #[serde(default)] pub b: Read<u64, 0x26fd6c0>,
        #[serde(default)] pub l: Option<Time>,
    }
}
pub mod at_1e9e210 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct QuestionSpec {
        pub N: String,
        pub D: String,
        pub u: usize,
        pub o: Read<Tree, 0x1e2d9a0>,
        #[serde(default)] pub so: Read<Tree, 0x1e36c10>,
    }
}
pub mod at_1ea6cb0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct BucketCounter {
        #[serde(default)] pub n: usize,
        #[serde(default)] pub t: Time,
    }
}
pub mod at_1ea7390 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct PriorityKey {
        pub r: New<u32>,
        pub o: New<u64>,
    }
}
pub mod at_1ea8510 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Ownership {
        #[serde(alias = "fraction")] pub f: f64,
        #[serde(alias = "basis")] pub b: Read<u64, 0x25decf0>,
    }
}
pub mod at_1ea8d00 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct FinishedDeposit {
        #[serde(alias = "user")] pub u: New<Hash<20>>,
        #[serde(alias = "usd")] pub s: u64,
        #[serde(alias = "time")] pub t: Time,
    }
}
pub mod at_1ea9800 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct PriorityGasPaid {
        #[serde(default)] pub w: Read<u64, 0x26fd6c0>,
        #[serde(default)] pub u: Read<u64, 0x25e08a0>,
        #[serde(default)] pub C: Read<u64, 0x25e1640>,
        #[serde(default)] pub P: Read<u64, 0x25e1640>,
    }
}
pub mod at_1eb4cf0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserTokenState {
        #[serde(default)] pub V: u64,
        #[serde(default)] pub U: Read<u64, 0x26fd6c0>,
        #[serde(default)] pub C: Read<u64, 0x26fd6c0>,
        #[serde(default)] pub r: Read<u64, 0x26fd6c0>,
        #[serde(default)] pub F: Read<u64, 0x26fd6c0>,
        #[serde(default)] pub T: Read<u64, 0x26fd6c0>,
    }
}
pub mod at_1ebee30 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct StakeDiscount {
        #[serde(alias = "boms_staked", alias = "bps_of_max_supply_staked")] pub boms: New<f64>,
        pub discount: New<f64>,
    }
}
pub mod at_1ec4460 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ParamsObject {
        pub hash: Read<[u8; 32], 0x298e150>,
    }
}
pub mod at_1ec4b80 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct SettledQuestionSpec {
        pub N: String,
        pub D: String,
        pub u: usize,
        pub o: Read<Tree, 0x1e36c10>,
    }
}
pub mod at_1ec9a20 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ErrDurGuard {
        pub err_duration: Duration,
        pub first_err_time: Option<Time>,
        pub last_err_time: Option<Time>,
    }
}
pub mod at_1eccce0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct LevelSummary {
        pub s: Read<u64, 0x269d730>,
        pub n: usize,
    }
}
pub mod at_1ecd460 {
    use super::*;
    #[derive(Deserialize)]
    pub struct MarginTierSerde {
        pub lower_bound: Read<u64, 0x25decf0>,
        pub max_leverage: New<NonZeroU8>,
        pub maintenance_deduction: Read<u64, 0x25decf0>,
    }
}
pub mod at_1ee1880 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct DepositVoteStats {
        #[serde(default)] pub ms: Option<Time>,
        #[serde(default)] pub nv: u64,
        #[serde(default)] pub ne: u64,
    }
}
pub mod at_1ee5190 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TokenSpec {
        pub name: New<String>,
        pub szDecimals: u8,
        pub weiDecimals: u8,
    }
}
pub mod at_1ee94c0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserAndUsd {
        pub user: New<Hash<20>>,
        pub usd: u64,
    }
}
pub mod at_1eea9b0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct GasAuction {
        pub bucket_guard: New<at_1f906c0::BucketGuard>,
        pub start_gas_wei: Read<u64, 0x26fd6c0>,
        pub end_gas_wei: Option<Read<u64, 0x26fd6c0>>,
        pub token: usize,
        pub initial_gas_to_last_auction_gas_ratio: NonZeroU64,
        pub min_gas: Read<u64, 0x26fd6c0>,
    }
}
pub mod at_1eecc90 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ScaledAndRawVlm {
        #[serde(default)] pub s: u64,
        #[serde(default)] pub r: u64,
    }
}
pub mod at_1ef5670 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MidToSpotOracleEmaTracker {
        pub e: Read<TreeMap<[u8; 56]>, 0x2d77c00>,
        pub g: at_1ec9a20::ErrDurGuard,
    }
}
pub mod at_1efb210 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Delegations {
        pub user_to_delegations: Read<InlineMap<Dropped<55>>, 0x2d99a30>,
        pub validator_to_state: Read<InlineMap<Dropped<63>>, 0x2d85f70>,
    }
}
pub mod at_1efc350 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ValidatorHardPolicy {
        pub q: f64,
        pub i: f64,
    }
}
pub mod at_1f018a0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Aqav2DailyInterestRecord {
        pub s: Read<u64, 0x26fd6c0>,
        pub r: f64,
        pub i: Read<u64, 0x26fd6c0>,
        pub a: bool,
    }
}
pub mod at_1f04c50 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct LevelSummary {
        pub s: Read<u64, 0x269de40>,
        pub n: usize,
    }
}
pub mod at_1f12800 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct GossipPriorityParams {
        pub gm: u64,
    }
}
pub mod at_1f16510 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ParamsObject {
        pub hash: Read<[u8; 32], 0x298e150>,
    }
}
pub mod at_1f16c30 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct EvmUserState {
        #[serde(default)] pub g: u64,
        #[serde(default)] pub t: usize,
        #[serde(default)] pub b: bool,
        #[serde(default)] pub T: Time,
    }
}
pub mod at_1f175c0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct StakingLinkTracker {
        #[serde(default)] pub user_to_staking_link2: Read<TreeMap<[u8; 41]>, 0x2d5b830>,
    }
}
pub mod at_1f17dc0 {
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
pub mod at_1f1ee60 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ParamsObject {
        pub hash: Read<[u8; 32], 0x298e150>,
        pub index: Read<u64, 0x26e6440>,
    }
}
pub mod at_1f29bc0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MakeQuorumState {
        pub t: Time,
    }
}
pub mod at_1f2f2b0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ReserveAccumulator {
        pub spot: usize,
        pub order_ntl: Read<u64, 0x25de660>,
        pub max_px: f64,
        pub ema: at_1f37f20::DeterministicEma,
    }
}
pub mod at_1f2feb0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct PublisherVisorVersionReport {
        pub version: Option<Hash<20>>,
        pub time: Time,
    }
}
pub mod at_1f30730 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct CValidatorState {
        pub register_time: Time,
        pub last_signer_change_time: Time,
        pub delegations_blocked: bool,
    }
}
pub mod at_1f31100 {
    use super::*;
    #[derive(Deserialize)]
    pub struct RawMarginTier {
        pub lowerBound: u64,
        pub maxLeverage: New<NonZeroU8>,
    }
}
pub mod at_1f32740 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Hardfork {
        pub version: u64,
        pub round: u64,
    }
}
pub mod at_1f32ee0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct EvmContract {
        pub address: New<Hash<20>>,
        pub evm_extra_wei_decimals: i8,
    }
}
pub mod at_1f37f20 {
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
pub mod at_1f42360 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct CumFunding {
        #[serde(default, alias = "all_time")] pub a: Read<u64, 0x25df3b0>,
        #[serde(default, alias = "since_open")] pub o: Read<u64, 0x25df3b0>,
        #[serde(default, alias = "since_change")] pub c: Read<u64, 0x25df3b0>,
    }
}
pub mod at_1f451b0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MmFees {
        pub maker_fraction_cutoff: f64,
        pub add: f64,
    }
}
pub mod at_1f4cb80 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ParamsObject {
        pub hash: Read<[u8; 32], 0x298e150>,
        pub full: bool,
    }
}
pub mod at_1f541b0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserAndNonce {
        #[serde(alias = "user")] pub u: New<Hash<20>>,
        #[serde(alias = "nonce")] pub n: u64,
    }
}
pub mod at_1f54af0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TwapTrigger {
        #[serde(default)] pub a: bool,
        pub p: Read<NonZeroValue, 0x269c7a0>,
    }
}
pub mod at_1f56230 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TotalWithdrawal {
        pub wei: Read<u64, 0x26fd6c0>,
        pub n: usize,
    }
}
pub mod at_1f569e0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ReferralState {
        #[serde(default, alias = "time_referred")] pub t: Time,
    }
}
pub mod at_1f5a4b0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ScheduledCancel {
        #[serde(default)] pub t: Option<Time>,
        #[serde(default)] pub n: usize,
    }
}
pub mod at_1f5c340 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MainAgent {
        #[serde(default, alias = "validUntil")] pub v: Option<Time>,
        #[serde(alias = "address")] pub a: New<Hash<20>>,
    }
}
pub mod at_1f62ed0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TwapHeapKey {
        pub next_slice_time: Time,
        pub user: New<Hash<20>>,
        pub twap_id: u64,
    }
}
pub mod at_1f64650 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ParentVaultState {
        pub mptc: Read<u64, 0x25e0210>,
        pub ptc: Read<u64, 0x25e0210>,
    }
}
pub mod at_1f65760 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Delegation {
        #[serde(alias = "locked_until")] pub t: Time,
        #[serde(alias = "wei")] pub w: Read<u64, 0x26fd6c0>,
    }
}
pub mod at_1f6bc20 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct ValidatorState {
        pub total_delegated: Read<u64, 0x26fd6c0>,
        pub delegator_to_epoch_delegation: Read<InlineMap<[u8; 47]>, 0x2d790b0>,
    }
}
pub mod at_1f6e1c0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct RetiredSigner {
        pub validator: New<Hash<20>>,
        pub last_epoch_round: u64,
    }
}
pub mod at_1f6ff40 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct CValidatorStake {
        #[serde(default, alias = "effective")] pub e: Read<u64, 0x26fd6c0>,
        #[serde(default, alias = "target")] pub t: Read<u64, 0x26fd6c0>,
    }
}
pub mod at_1f76fb0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct UserBalance {
        #[serde(default)] pub t: Read<u64, 0x26fd6c0>,
        #[serde(default)] pub h: Read<u64, 0x26fd6c0>,
        #[serde(default)] pub e: Read<u64, 0x25dfb60>,
    }
}
pub mod at_1f89700 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct AddCrossScaledVlm {
        #[serde(default)] pub a: u64,
        #[serde(default)] pub c: u64,
    }
}
pub mod at_1f90020 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct Hip3ApprovedUserState {
        #[serde(default)] pub r: bool,
        #[serde(default)] pub b: bool,
    }
}
pub mod at_1f906c0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct BucketGuard {
        pub last_bucket: u64,
        pub bucket_millis: NonZeroU64,
    }
}
pub mod at_1f92800 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct DestinationAndUsd {
        pub destination: New<Hash<20>>,
        pub usd: u64,
    }
}
pub mod at_1f98d40 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct TemplateTracker {
        pub ntt: Read<InlineMap<Dropped<151>>, 0x2d5ef70>,
    }
}
pub mod at_52615c0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct MmFees {
        pub maker_fraction_cutoff: f64,
        pub add: f64,
    }
}
pub mod at_5266fc0 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct StakeDiscount {
        #[serde(alias = "boms_staked", alias = "bps_of_max_supply_staked")] pub boms: New<f64>,
        pub discount: New<f64>,
    }
}
pub mod at_526b810 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct VisorTimeLock {
        pub seen_time: Time,
        pub binary_hash: Hash<32>,
        pub socially_verified: bool,
        #[serde(default)] pub quorum_verified: bool,
    }
}
pub mod at_526d450 {
    use super::*;
    #[derive(Deserialize, Default)]
    pub struct AlertConfig {
        pub bucket_limit_mult_threshold: usize,
    }
}

#[derive(Deserialize)]
pub enum Leverage {
    #[serde(skip)] V0(u32),
    /// Variant 1, read at 0x1dfcc40.
    Isolated {
        #[serde(alias = "leverage")] l: New<NonZeroU32>,
        #[serde(alias = "raw_usd")] u: Read<u64, 0x25df3b0>,
    },
}

#[derive(Deserialize)]
pub enum SetUsdcRouting {
    #[serde(skip)] V0,
    /// Variant 1, read at 0x1df82c0.
    PreferCctp {
        i: u64,
        a: u64,
    },
}

#[derive(Deserialize)]
pub enum UsdcRouting {
    #[serde(skip)] V0,
    /// Variant 1, read at 0x1e0da40.
    PreferCctp {
        i: Read<u64, 0x25e0210>,
        a: Read<u64, 0x25e0210>,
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
    /// Variant 53, read at 0x1e1c830.
    HaltPerpTrading {
        a: New<u32>,
        i: bool,
    },
    #[serde(skip)] V54, #[serde(skip)] V55, #[serde(skip)] V56, #[serde(skip)] V57,
    /// Variant 58, read at 0x1e09da0.
    ModifyCStakingPeriods {
        s: Option<NonZeroU64>,
        j: Option<NonZeroU64>,
    },
    #[serde(skip)] V59, #[serde(skip)] V60, #[serde(skip)] V61,
    /// Variant 62, read at 0x1e1e5a0.
    SetReserveAccumulator {
        o: u64,
        d: New<String>,
        m: New<String>,
    },
    /// Variant 63, read at 0x1e17ef0.
    UnjailSigner {
        s: New<Hash<20>>,
    },
    #[serde(skip)] V64, #[serde(skip)] V65, #[serde(skip)] V66, #[serde(skip)] V67(Owned<4>),
    #[serde(skip)] V68, #[serde(skip)] V69, #[serde(skip)] V70, #[serde(skip)] V71, #[serde(skip)] V72,
    #[serde(skip)] V73, #[serde(skip)] V74,
    /// Variant 75, read at 0x1e10280.
    SetEvmBlockDuration {
        i: bool,
        s: NonZeroU64,
    },
    /// Variant 76, read at 0x1e01790.
    SetEvmPrecompileEnabled {
        a: New<Hash<20>>,
        e: bool,
    },
    #[serde(skip)] V77, #[serde(skip)] V78, #[serde(skip)] V79, #[serde(skip)] V80,
    /// Variant 81, read at 0x1e142b0.
    EnableQuoteToken {
        t: usize,
        a: bool,
    },
    #[serde(skip)] V82, #[serde(skip)] V83,
    /// Variant 84, read at 0x1e04280.
    SetPerpDexTransferLimits {
        d: Option<String>,
        t: u64,
        u: u64,
    },
    /// Variant 85, read at 0x1e06a50.
    SetPerpDexOpenInterestSzCapPerPerp {
        d: Option<String>,
        o: u64,
    },
    /// Variant 86, read at 0x1e16c00.
    SetPerpDexOpenInterestCap {
        d: Option<String>,
        o: u64,
    },
    /// Variant 87, read at 0x1e02c30.
    SetPerpDexDailyPxRange {
        d: Option<String>,
        r: NonZeroU64,
    },
    /// Variant 88, read at 0x1dfdc40.
    SetPerpDexMaxNUsersWithPositions {
        d: Option<String>,
        m: usize,
    },
    #[serde(skip)] V89, #[serde(skip)] V90, #[serde(skip)] V91,
    /// Variant 92, read at 0x1e05fc0.
    SetCoreWriterActionEnabled {
        v: u8,
        a: u64,
        e: bool,
    },
    #[serde(skip)] V93, #[serde(skip)] V94(Owned<3>), #[serde(skip)] V95, #[serde(skip)] V96,
    #[serde(skip)] V97, #[serde(skip)] V98, #[serde(skip)] V99, #[serde(skip)] V100,
    /// Variant 101, read at 0x1dfd3e0.
    SetOutcomeFeeScale {
        scale: New<String>,
    },
    #[serde(skip)] V102, #[serde(skip)] V103(Owned<5>), #[serde(skip)] V104, #[serde(skip)] V105,
    #[serde(skip)] V106, #[serde(skip)] V107, #[serde(skip)] V108, #[serde(skip)] V109,
    #[serde(skip)] V110, #[serde(skip)] V111, #[serde(skip)] V112(Owned<0>), #[serde(skip)] V113,
    #[serde(skip)] V114, #[serde(skip)] V115, #[serde(skip)] V116,
    /// Variant 117, read at 0x1df6130.
    SetL1HashAdditionalRequirements {
        t: New<String>,
    },
    /// Variant 118, read at 0x1dff410.
    SetFinishedDepositVotePruneDuration {
        t: New<String>,
    },
    #[serde(skip)] V119, #[serde(skip)] V120, #[serde(skip)] V121(Owned<2>), #[serde(skip)] V122,
    #[serde(skip)] V123, #[serde(skip)] V124,
    /// Variant 125, read at 0x1e056d0.
    SetAqav2InterestEnabled {
        t: usize,
        e: bool,
    },
    #[serde(skip)] V126, #[serde(skip)] V127, #[serde(skip)] V128, #[serde(skip)] V129,
    #[serde(skip)] V130(Owned<4>), #[serde(skip)] V131, #[serde(skip)] V132, #[serde(skip)] V133,
}

crate::capture::readers! {
    at_40630d0::UserState;
    Leverage;
    SetUsdcRouting;
    UsdcRouting;
    VoteGlobalAction;
    at_1e4a6d0::PriorityDequeEntry;
    at_1e4d380::CWithdrawal;
    at_1e51aa0::LiquidationCounters;
    at_1e58fa0::MultiSigTracker;
    at_1e5d0e0::LatestValue;
    at_1e5d850::DelayedActionId;
    at_1e6e3c0::ParamsObject;
    at_1e722f0::BucketLimits;
    at_1e73300::Point;
    at_1e73a40::PriorityRateDelayParams;
    at_1e74760::ParamsObject;
    at_1e74e80::EpochDelegation;
    at_1e848c0::Mempool;
    at_1e889a0::RawRateCurve;
    at_1e95410::TwapTrigger;
    at_1e9aec0::UserState;
    at_1e9e210::QuestionSpec;
    at_1ea6cb0::BucketCounter;
    at_1ea7390::PriorityKey;
    at_1ea8510::Ownership;
    at_1ea8d00::FinishedDeposit;
    at_1ea9800::PriorityGasPaid;
    at_1eb4cf0::UserTokenState;
    at_1ebee30::StakeDiscount;
    at_1ec4460::ParamsObject;
    at_1ec4b80::SettledQuestionSpec;
    at_1ec9a20::ErrDurGuard;
    at_1eccce0::LevelSummary;
    at_1ecd460::MarginTierSerde;
    at_1ee1880::DepositVoteStats;
    at_1ee5190::TokenSpec;
    at_1ee94c0::UserAndUsd;
    at_1eea9b0::GasAuction;
    at_1eecc90::ScaledAndRawVlm;
    at_1ef5670::MidToSpotOracleEmaTracker;
    at_1efb210::Delegations;
    at_1efc350::ValidatorHardPolicy;
    at_1f018a0::Aqav2DailyInterestRecord;
    at_1f04c50::LevelSummary;
    at_1f12800::GossipPriorityParams;
    at_1f16510::ParamsObject;
    at_1f16c30::EvmUserState;
    at_1f175c0::StakingLinkTracker;
    at_1f17dc0::Hip3Limits;
    at_1f1ee60::ParamsObject;
    at_1f29bc0::MakeQuorumState;
    at_1f2f2b0::ReserveAccumulator;
    at_1f2feb0::PublisherVisorVersionReport;
    at_1f30730::CValidatorState;
    at_1f31100::RawMarginTier;
    at_1f32740::Hardfork;
    at_1f32ee0::EvmContract;
    at_1f37f20::DeterministicEma;
    at_1f42360::CumFunding;
    at_1f451b0::MmFees;
    at_1f4cb80::ParamsObject;
    at_1f541b0::UserAndNonce;
    at_1f54af0::TwapTrigger;
    at_1f56230::TotalWithdrawal;
    at_1f569e0::ReferralState;
    at_1f5a4b0::ScheduledCancel;
    at_1f5c340::MainAgent;
    at_1f62ed0::TwapHeapKey;
    at_1f64650::ParentVaultState;
    at_1f65760::Delegation;
    at_1f6bc20::ValidatorState;
    at_1f6e1c0::RetiredSigner;
    at_1f6ff40::CValidatorStake;
    at_1f76fb0::UserBalance;
    at_1f89700::AddCrossScaledVlm;
    at_1f90020::Hip3ApprovedUserState;
    at_1f906c0::BucketGuard;
    at_1f92800::DestinationAndUsd;
    at_1f98d40::TemplateTracker;
    at_52615c0::MmFees;
    at_5266fc0::StakeDiscount;
    at_526b810::VisorTimeLock;
    at_526d450::AlertConfig;
}
#[derive(Deserialize)]
pub enum UserAbstraction {
    #[serde(rename = "d", alias = "default", alias = "dexAbstraction", alias = "e")]
    Default,
    #[serde(rename = "disabled", alias = "i")]
    Disabled,
    #[serde(rename = "z")]
    Zero,
    #[serde(rename = "u", alias = "unifiedAccount")]
    UnifiedAccount,
    #[serde(rename = "p", alias = "portfolioMargin")]
    PortfolioMargin,
}
pub mod at_40630d0 {
    use super::*;
    use std::mem::{offset_of, size_of};

    impl Default for UserAbstraction {
        fn default() -> Self { Self::Default }
    }
    #[derive(Deserialize, Default)]
    pub struct UserState {
        #[serde(default)] pub ln: u64,
        #[serde(default)] pub R: usize,
        #[serde(default)] pub C: i64,
        #[serde(default)] pub P: i64,
        #[serde(default)] pub t: Time,
        #[serde(default)] pub no: usize,
        #[serde(default)] pub f: bool,
        #[serde(default)] pub r: usize,
        #[serde(default)] pub a: UserAbstraction,
        #[serde(default)] pub s: Option<bool>,
    }

    const _: () = {
        assert!(size_of::<UserState>() == 64);
        assert!(!std::mem::needs_drop::<UserState>());
        assert!(offset_of!(UserState, ln) == 0);
        assert!(offset_of!(UserState, R) == 8);
        assert!(offset_of!(UserState, C) == 16);
        assert!(offset_of!(UserState, P) == 24);
        assert!(offset_of!(UserState, no) == 32);
        assert!(offset_of!(UserState, r) == 40);
        assert!(offset_of!(UserState, t) == 48);
        assert!(offset_of!(UserState, a) == 60);
        assert!(offset_of!(UserState, s) == 61);
        assert!(offset_of!(UserState, f) == 62);
    };
}

type Entry = (New<Hash<20>>, at_40630d0::UserState);
struct Entries;
impl<'de> serde::de::Visitor<'de> for Entries {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a sequence of user entries")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<(), A::Error> {
        std::hint::black_box(A::next_element::<Entry> as *const ());
        Ok(())
    }
}

#[no_mangle]
pub fn keep_entries(d: &mut super::Reader) -> Result<(), serde_json::Error> {
    serde::Deserializer::deserialize_seq(d, Entries)
}

type Entry2 = (New<Hash<20>>, at_1f16c30::EvmUserState);
struct Entries2;
impl<'de> serde::de::Visitor<'de> for Entries2 {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a sequence of evm user entries")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<(), A::Error> {
        std::hint::black_box(A::next_element::<Entry2> as *const ());
        Ok(())
    }
}

#[no_mangle]
pub fn keep_entries2(d: &mut super::Reader) -> Result<(), serde_json::Error> {
    serde::Deserializer::deserialize_seq(d, Entries2)
}
