//! Oracle, ReferenceOracle, MedianStreamTracker, ValidatorL1StreamTracker,
//! Hip3Schema, MainOrHip3, and Clearinghouse MessagePack decoders (Wave 12).
use super::*;
use crate::votes::{TemplateId, OutcomeSubDeployerActionVariant};
use std::collections::BTreeSet;
use std::num::NonZeroU8;

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum SpecialRefOracleKey {
    UsdtUsdcPx,
    NativePx,
}

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleKey {
    #[serde(rename = "s")]
    Special(SpecialRefOracleKey),
    #[serde(rename = "p")]
    Perp(exch::Perp, OracleKind),
}

#[derive(De)]
pub struct OracleKindMap<T>(pub [T; 3]);

#[derive(De)]
pub struct OraclePx {
    #[serde(rename = "u", alias = "last_update_time", default)]
    pub u: Time,
    #[serde(rename = "p", alias = "px")]
    pub p: Px,
    #[serde(rename = "d", alias = "daily_px")]
    pub d: Px,
}

#[derive(De)]
pub enum OracleUpdateSource {
    Oracle,
    ReferenceOracle,
}

#[derive(De)]
pub struct OracleUpdates {
    pub u: OracleKindMap<Vec<(exch::Perp, Px)>>,
    pub l: OracleUpdateSource,
}

fn none_opt<T>() -> Option<T> { None }

#[derive(De)]
#[serde(deny_unknown_fields, bound(deserialize = "V: Deserialize<'de>"))]
pub struct MedianStreamTracker<V> {
    pub v: L1Map<CValidator, small::LatestValue<V>>,
    pub b: BucketGuard,
    #[serde(default = "none_opt")]
    pub m: Option<V>,
}

#[derive(De)]
pub struct ValidatorL1StreamTracker {
    pub risk_free_rate: MedianStreamTracker<f64>,
}

#[derive(De)]
pub struct ReferenceOracleConfigs {
    pub d: trackers::ReferenceOracleConfig,
    #[serde(default)]
    pub kto: L1Map<ReferenceOracleKey, trackers::ReferenceOracleConfigChange>,
}

#[derive(De)]
pub struct ReferenceOracle {
    pub ktm: L1Map<ReferenceOracleKey, MedianStreamTracker<Px>>,
    pub utl: L1Map<User, Time>,
    pub roc: ReferenceOracleConfigs,
    #[serde(default)]
    pub pxdg: L1Map<ReferenceOracleKey, small::ErrDurGuard>,
}

#[derive(De)]
pub struct PxEmaTracker(pub small::DeterministicEma);

#[derive(De, Default)]
pub struct MidToSpotOracleEmaTracker {
    pub e: L1Map<exch::Perp, small::DeterministicEma>,
    pub g: small::ErrDurGuard,
}

#[derive(De)]
pub struct Oracle {
    pub pxs2: Vec<OracleKindMap<OraclePx>>,
    #[serde(default)]
    pub err_dur_guard: small::ErrDurGuard,
    #[serde(alias = "r")]
    pub ror: ReferenceOracle,
    #[serde(default)]
    pub lmpe: L1Map<exch::Perp, PxEmaTracker>,
    #[serde(default)]
    pub msoe: MidToSpotOracleEmaTracker,
    #[serde(default)]
    pub pmpo: L1Map<exch::Perp, Px>,
    #[serde(default)]
    pub pmep: L1Map<exch::Perp, Px>,
    #[serde(default)]
    pub psro: L1Map<exch::Perp, exch::Spot>,
    #[serde(default)]
    pub mpcg: L1Map<ReferenceOracleKey, small::ErrDurGuard>,
}

#[derive(De, Default)]
pub struct StarUserState {
    #[serde(default)]
    pub r: bool,
    #[serde(default)]
    pub b: bool,
}

#[derive(De, Default)]
pub struct StarState {
    #[serde(default)]
    pub r#as: L1Map<User, Option<StarUserState>>,
    #[serde(default)]
    pub mes: L1Map<exch::Perp, exch::Perp>,
}

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum StarAction { ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Hip3DeployAction {
    RegisterAsset, SetOracle, InsertMarginTable, SetFeeRecipient, HaltTrading, SetMarginTableIds, SetOpenInterestCaps,
    SetFundingMultipliers, SetMarginModes, SetDeployerFees, SetFundingInterestRates, DisableDex, SetPerpAnnotation,
    MigrateDexQuoteToken, SetFundingClamps, Hip3Star(StarAction),
}
#[derive(De, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum GrowthMode { Enabled, Disabled, Blocked }
#[derive(De)]
pub struct Hip3DeployerFee { pub fs: f64, pub gm: GrowthMode }
#[derive(De)]
pub struct Hip3DeployerFeeState { pub df: Hip3DeployerFee, pub lct: Option<Time> }

#[derive(De)]
pub struct Hip3Schema {
    pub name: String,
    pub full_name: String,
    pub deployer: exch::Hip3Deployer,
    #[serde(default)]
    pub oracle_updater: Option<User>,
    #[serde(default)]
    pub fee_recipient: Option<User>,
    #[serde(default)]
    pub asset_to_oi_cap: L1Map<exch::Perp, Ntl>,
    #[serde(default)]
    pub sub_deployers: L1Map<Hip3DeployAction, BTreeSet<User>>,
}

#[derive(De)]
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
        #[serde(default)]
        hip3_backstop_liquidator_state: exch::Hip3BackstopLiquidatorState,
        #[serde(default)]
        ss: Option<StarState>,
        #[serde(default)]
        df: exch::SeqMap<exch::Perp, Hip3DeployerFeeState>,
    },
}

#[derive(De)]
pub struct UsdcNtlScaleSerde(pub f64, pub u64);

#[derive(De)]
#[serde(from = "UsdcNtlScaleSerde")]
pub struct UsdcNtlScale(pub f64);
impl From<UsdcNtlScaleSerde> for UsdcNtlScale { fn from(x: UsdcNtlScaleSerde) -> Self { Self(x.0) } }

#[derive(De, Clone, Copy)]
pub struct MaxLeverage(pub NonZeroU8);


#[derive(De)]
pub struct Clearinghouse {
    pub meta: trackers::PerpMeta,
    pub user_states: trackers::UserStates,
    pub oracle: Oracle,
    pub total_net_deposit: Ntli,
    pub total_non_bridge_deposit: Ntl,
    pub perform_auto_deleveraging: bool,
    pub adl_shortfall_remaining: Ntl,
    pub bridge2_withdraw_fee: UsdcNtl,
    #[serde(default)]
    pub daily_exchange_scaled_and_raw_vlms: L1Map<exch::Date, book::AddCrossScaledVlm>,
    pub halted_assets: BTreeSet<exch::Perp>,
    pub override_max_signed_distances_from_oracle: L1Map<exch::Perp, f64>,
    pub max_withdraw_leverage: MaxLeverage,
    pub last_set_global_time: Time,
    #[serde(default)]
    pub lnsgt: Time,
    pub usdc_ntl_scale: UsdcNtlScale,
    pub isolated_external: L1Map<exch::Perp, f64>,
    pub isolated_oracle: L1Map<exch::Perp, f64>,
    pub moh: MainOrHip3,
    #[serde(default)]
    pub znfn: Ntl,
}


#[derive(De)]
pub struct Template {
    pub r: trackers::TemplateRole,
    pub n: String,
    pub d: String,
    pub k: L1Map<String, votes::KeywordHint>,
}

#[derive(De, Default)]
pub struct SettledOutcomeHistory {
    pub sots: exch::SeqMap<exch::SettledOutcome, exch::SettledOutcomeSpec>,
    pub sotq: exch::SeqMap<exch::SettledOutcome, exch::SettledQuestion>,
    pub sqts: exch::SeqMap<exch::SettledQuestion, exch::SettledQuestionSpec>,
    pub sqp: VecDeque<exch::Outcome>,
    pub sqpq: VecDeque<exch::Question>,
}

#[derive(De, Default)]
pub struct TemplateTracker {
    pub ntt: L1Map<TemplateId, Template>,
}

#[derive(De)]
pub struct OutcomeDeployerState {
    pub at: Time,
    pub ndo: u64,
    pub vnm: String,
    pub a: bool,
    #[serde(default)]
    pub sd: L1Map<OutcomeSubDeployerActionVariant, BTreeSet<User>>,
}

fn def_50() -> u64 { 50 }
fn def_20() -> u64 { 20 }
fn def_100() -> u64 { 100 }
fn def_1000() -> u64 { 1000 }

#[derive(De)]
pub struct OutcomeTracker {
    pub nou: exch::Outcome,
    pub nqu: exch::Question,
    #[serde(default)]
    pub fs: f64,
    #[serde(default)]
    pub l: bool,
    #[serde(default)]
    pub ndo: u64,
    #[serde(default, rename = "mut")]
    pub mut_val: u64,
    #[serde(default)]
    pub uoa: bool,
    pub mdo: u64,
    #[serde(default = "def_50")]
    pub mdod: u64,
    #[serde(default = "def_20")]
    pub mnd: u64,
    #[serde(default = "def_100")]
    pub mao: u64,
    #[serde(default = "def_1000")]
    pub mnao: u64,
    #[serde(default = "def_1000")]
    pub mnaq: u64,
    #[serde(default)]
    pub den: bool,
    #[serde(default)]
    pub tem: TemplateTracker,
    #[serde(default)]
    pub dts: L1Map<User, OutcomeDeployerState>,
    pub utd: BTreeSet<Token>,
    pub tto: exch::SeqMap<Token, exch::Outcome>,
    #[serde(default)]
    pub otq: exch::SeqMap<exch::Outcome, exch::Question>,
    pub ots: exch::SeqMap<exch::Outcome, exch::OutcomeSpec>,
    #[serde(default)]
    pub qts: exch::SeqMap<exch::Question, exch::QuestionSpec>,
}

fn both<T: de::DeserializeOwned>(b: &[u8]) {
    use_it::<T>(b);
    use_it::<Option<T>>(b);
}

pub fn run(b: &[u8]) {
    both::<OracleKind>(b);
    both::<SpecialRefOracleKey>(b);
    both::<ReferenceOracleKey>(b);
    both::<OraclePx>(b);
    both::<OracleKindMap<OraclePx>>(b);
    both::<OracleUpdates>(b);
    both::<MedianStreamTracker<Px>>(b);
    both::<MedianStreamTracker<f64>>(b);
    both::<ValidatorL1StreamTracker>(b);
    both::<ReferenceOracleConfigs>(b);
    both::<ReferenceOracle>(b);
    both::<PxEmaTracker>(b);
    both::<MidToSpotOracleEmaTracker>(b);
    both::<Oracle>(b);
    both::<StarUserState>(b);
    both::<StarState>(b);
    both::<Hip3Schema>(b);
    both::<MainOrHip3>(b);
    both::<UsdcNtlScaleSerde>(b);
    both::<MaxLeverage>(b);
    both::<Clearinghouse>(b);
    both::<Template>(b);
    both::<SettledOutcomeHistory>(b);
    both::<TemplateTracker>(b);
    both::<OutcomeDeployerState>(b);
    both::<OutcomeTracker>(b);
}
