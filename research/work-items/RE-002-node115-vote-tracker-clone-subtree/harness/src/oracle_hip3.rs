//! Oracles, the deployed perpetual dex records and the perpetual clearinghouse.
use super::*;
use crate::votes::{TemplateId, OutcomeSubDeployerActionVariant};
use std::collections::BTreeSet;
use std::num::NonZeroU8;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SpecialRefOracleKey {
    UsdtUsdcPx,
    NativePx,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleKey {
    Special(SpecialRefOracleKey),

    Perp(exch::Perp, OracleKind),
}

#[derive(Clone)]
pub struct OracleKindMap<T>(pub [T; 3]);

#[derive(Clone)]
pub struct OraclePx {
    pub u: Time,
    pub p: Px,
    pub d: Px,
}

#[derive(Clone)]
pub enum OracleUpdateSource {
    Oracle,
    ReferenceOracle,
}

#[derive(Clone)]
pub struct OracleUpdates {
    pub u: OracleKindMap<Vec<(exch::Perp, Px)>>,
    pub l: OracleUpdateSource,
}

#[derive(Clone)]
pub struct MedianStreamTracker<V> {
    pub v: L1Map<CValidator, small::LatestValue<V>>,
    pub b: BucketGuard,
    pub m: Option<V>,
}

#[derive(Clone)]
pub struct ValidatorL1StreamTracker {
    pub risk_free_rate: MedianStreamTracker<f64>,
}

#[derive(Clone)]
pub struct ReferenceOracleConfigs {
    pub d: trackers::ReferenceOracleConfig,
    pub kto: L1Map<ReferenceOracleKey, trackers::ReferenceOracleConfigChange>,
}

#[derive(Clone)]
pub struct ReferenceOracle {
    pub ktm: L1Map<ReferenceOracleKey, MedianStreamTracker<Px>>,
    pub utl: L1Map<User, Time>,
    pub roc: ReferenceOracleConfigs,
    pub pxdg: L1Map<ReferenceOracleKey, small::ErrDurGuard>,
}

#[derive(Clone)]
pub struct PxEmaTracker(pub small::DeterministicEma);

#[derive(Clone)]
pub struct MidToSpotOracleEmaTracker {
    pub e: L1Map<exch::Perp, small::DeterministicEma>,
    pub g: small::ErrDurGuard,
}

#[derive(Clone)]
pub struct Oracle {
    pub pxs2: Vec<OracleKindMap<OraclePx>>,
    pub err_dur_guard: small::ErrDurGuard,
    pub ror: ReferenceOracle,
    pub lmpe: L1Map<exch::Perp, PxEmaTracker>,
    pub msoe: MidToSpotOracleEmaTracker,
    pub pmpo: L1Map<exch::Perp, Px>,
    pub pmep: L1Map<exch::Perp, Px>,
    pub psro: L1Map<exch::Perp, exch::Spot>,
    pub mpcg: L1Map<ReferenceOracleKey, small::ErrDurGuard>,
}

#[derive(Clone)]
pub struct StarUserState {
    pub r: bool,
    pub b: bool,
}

#[derive(Clone)]
pub struct StarState {
    pub r#as: L1Map<User, Option<StarUserState>>,
    pub mes: L1Map<exch::Perp, exch::Perp>,
}

#[derive(Clone)]
pub struct Hip3Schema {
    pub name: String,
    pub full_name: String,
    pub deployer: exch::Hip3Deployer,
    pub oracle_updater: Option<User>,
    pub fee_recipient: Option<User>,
    pub asset_to_oi_cap: L1Map<exch::Perp, Ntl>,
    pub sub_deployers: L1Map<Hip3DeployAction, BTreeSet<User>>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StarAction { ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hip3DeployAction {
    RegisterAsset, SetOracle, InsertMarginTable, SetFeeRecipient, HaltTrading, SetMarginTableIds, SetOpenInterestCaps,
    SetFundingMultipliers, SetMarginModes, SetDeployerFees, SetFundingInterestRates, DisableDex, SetPerpAnnotation,
    MigrateDexQuoteToken, SetFundingClamps, Hip3Star(StarAction),
}
#[derive(Clone, Copy)] pub enum GrowthMode { Enabled, Disabled, Blocked }
#[derive(Clone, Copy)] pub struct Hip3DeployerFee { pub fs: f64, pub gm: GrowthMode }
#[derive(Clone, Copy)] pub struct Hip3DeployerFeeState { pub df: Hip3DeployerFee, pub lct: Option<Time> }
#[derive(Clone)]
pub enum MainOrHip3 {
    Main {
        asset_to_recent_oi: L1Map<exch::Perp, Ntli>,
        override_max_oi_per_second: L1Map<exch::Perp, Ntl>,
        reset_recent_oi_bucket_guard: BucketGuard,
        assets_at_open_interest_cap: BTreeSet<exch::Perp>,
    },
    Hip3 {
        limits: records::Hip3Limits,
        schema: Box<Hip3Schema>,
        state: exch::Hip3State,
        hip3_backstop_liquidator_state: exch::Hip3BackstopLiquidatorState,
        ss: Option<StarState>,
        df: exch::SeqMap<exch::Perp, Hip3DeployerFeeState>,
    },
}

#[derive(Clone)]
pub struct UsdcNtlScaleSerde(pub Token);

#[derive(Clone, Copy)]
pub struct MaxLeverage(pub NonZeroU8);

#[derive(Clone)]
pub struct Clearinghouse {
    pub meta: trackers::PerpMeta,
    pub user_states: trackers::UserStates,
    pub oracle: Oracle,
    pub total_net_deposit: Ntli,
    pub total_non_bridge_deposit: Ntl,
    pub perform_auto_deleveraging: bool,
    pub adl_shortfall_remaining: Ntl,
    pub daily_exchange_scaled_and_raw_vlms: book::DailyScaledVlms,
    pub bridge2_withdraw_fee: UsdcNtl,
    pub halted_assets: BTreeSet<exch::Perp>,
    pub override_max_signed_distances_from_oracle: L1Map<exch::Perp, f64>,
    pub max_withdraw_leverage: MaxLeverage,
    pub last_set_global_time: Time,
    pub lnsgt: Time,
    pub usdc_ntl_scale: UsdcNtlScaleSerde,
    pub isolated_external: L1Map<exch::Perp, f64>,
    pub isolated_oracle: L1Map<exch::Perp, f64>,
    pub moh: MainOrHip3,
    pub znfn: Ntl,
}

#[derive(Clone)]
pub struct Template {
    pub r: trackers::TemplateRole,
    pub n: String,
    pub d: String,
    pub k: L1Map<String, votes::KeywordHint>,
}

#[derive(Clone)]
pub struct SettledOutcomeHistory {
    pub sots: exch::SeqMap<exch::SettledOutcome, exch::SettledOutcomeSpec>,
    pub sotq: exch::SeqMap<exch::SettledOutcome, exch::SettledQuestion>,
    pub sqts: exch::SeqMap<exch::SettledQuestion, exch::SettledQuestionSpec>,
    pub sqp: VecDeque<exch::Outcome>,
    pub sqpq: VecDeque<exch::Question>,
}

#[derive(Clone)]
pub struct TemplateTracker {
    pub ntt: L1Map<TemplateId, Template>,
}

#[derive(Clone)]
pub struct OutcomeDeployerState {
    pub at: Time,
    pub ndo: u64,
    pub vnm: String,
    pub a: bool,
    pub sd: L1Map<OutcomeSubDeployerActionVariant, BTreeSet<User>>,
}

#[derive(Clone)]
pub struct OutcomeTracker {
    pub nou: exch::Outcome,
    pub nqu: exch::Question,
    pub fs: f64,
    pub l: bool,
    pub ndo: u64,
    pub mut_val: u64,
    pub uoa: bool,
    pub mdo: u64,
    pub mdod: u64,
    pub mnd: u64,
    pub mao: u64,
    pub mnao: u64,
    pub mnaq: u64,
    pub den: bool,
    pub tem: TemplateTracker,
    pub dts: L1Map<User, OutcomeDeployerState>,
    pub utd: BTreeSet<Token>,
    pub tto: exch::SeqMap<Token, exch::Outcome>,
    pub otq: exch::SeqMap<exch::Outcome, exch::Question>,
    pub ots: exch::SeqMap<exch::Outcome, exch::OutcomeSpec>,
    pub qts: exch::SeqMap<exch::Question, exch::QuestionSpec>,
}

/// Offsets that the clone 0x5b45e30 reads from each 0x510-byte row.
mod sizes {
    use super::*;
    macro_rules! at { ($t:ty: $($f:ident $o:literal),*) => { $(const _: [(); $o] = [(); std::mem::offset_of!($t, $f)];)* } }
    const _: [(); 0xb0] = [(); std::mem::size_of::<Hip3Schema>()];
    const _: [(); 0x130] = [(); std::mem::size_of::<MainOrHip3>()];
    const _: [(); 0x510] = [(); std::mem::size_of::<Clearinghouse>()];
    at!(Hip3Schema: name 0, full_name 0x18, asset_to_oi_cap 0x30, sub_deployers 0x50, deployer 0x70, oracle_updater 0x84, fee_recipient 0x99);
    at!(Clearinghouse: meta 0, user_states 0x60, oracle 0x148, daily_exchange_scaled_and_raw_vlms 0x2f8, override_max_signed_distances_from_oracle 0x318, isolated_external 0x338,
        isolated_oracle 0x358, moh 0x378, halted_assets 0x4c8, last_set_global_time 0x4f0, lnsgt 0x4fc, perform_auto_deleveraging 0x508, max_withdraw_leverage 0x509);
}
