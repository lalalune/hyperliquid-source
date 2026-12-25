//! Oracle, ReferenceOracle, MedianStreamTracker, ValidatorL1StreamTracker,
//! Hip3Schema, MainOrHip3, and Clearinghouse MessagePack decoders (Wave 12).
use super::*;
use std::collections::{BTreeSet, VecDeque};
use std::num::NonZeroU8;

#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}

#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum SpecialRefOracleKey {
    UsdtUsdcPx,
    NativePx,
}

#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReferenceOracleKey {
    #[serde(rename = "s")]
    Special(SpecialRefOracleKey),
    #[serde(rename = "p")]
    Perp(exch::Perp, OracleKind),
}

#[derive(Ser, PartialEq)]
pub struct OracleKindMap<T>(pub [T; 3]);

#[derive(Ser, PartialEq)]
pub struct OraclePx {
    #[serde(rename = "u", skip_serializing_if = "is_default")]
    pub u: Time,
    #[serde(rename = "p")]
    pub p: Px,
    #[serde(rename = "d")]
    pub d: Px,
}

#[derive(Ser, PartialEq)]
pub enum OracleUpdateSource {
    Oracle,
    ReferenceOracle,
}

#[derive(Ser, PartialEq)]
pub struct OracleUpdates {
    pub u: OracleKindMap<Vec<(exch::Perp, Px)>>,
    pub l: OracleUpdateSource,
}

fn none_opt<T>() -> Option<T> { None }

#[derive(Ser, PartialEq)]

pub struct MedianStreamTracker<V> {
    pub v: L1Map<CValidator, small::LatestValue<V>>,
    pub b: BucketGuard,

    pub m: Option<V>,
}

#[derive(Ser, PartialEq)]
pub struct ValidatorL1StreamTracker {
    pub risk_free_rate: MedianStreamTracker<f64>,
}

#[derive(Ser, PartialEq)]
pub struct ReferenceOracleConfigs {
    pub d: trackers::ReferenceOracleConfig,
    #[serde(skip_serializing_if = "is_default")]
    pub kto: L1Map<ReferenceOracleKey, trackers::ReferenceOracleConfigChange>,
}

#[derive(Ser, PartialEq)]
pub struct ReferenceOracle {
    pub ktm: L1Map<ReferenceOracleKey, MedianStreamTracker<Px>>,
    pub utl: L1Map<User, Time>,
    pub roc: ReferenceOracleConfigs,
    #[serde(skip_serializing_if = "is_default")]
    pub pxdg: L1Map<ReferenceOracleKey, small::ErrDurGuard>,
}

#[derive(Ser, PartialEq)]
pub struct PxEmaTracker(pub small::DeterministicEma);

#[derive(Ser, Default, PartialEq)]
pub struct MidToSpotOracleEmaTracker {
    pub e: L1Map<exch::Perp, small::DeterministicEma>,
    pub g: small::ErrDurGuard,
}

#[derive(Ser, PartialEq)]
pub struct Oracle {
    pub pxs2: Vec<OracleKindMap<OraclePx>>,
    #[serde(skip_serializing_if = "is_default")]
    pub err_dur_guard: small::ErrDurGuard,
    pub ror: ReferenceOracle,
    #[serde(skip_serializing_if = "is_default")]
    pub lmpe: L1Map<exch::Perp, PxEmaTracker>,
    #[serde(skip_serializing_if = "is_default")]
    pub msoe: MidToSpotOracleEmaTracker,
    #[serde(skip_serializing_if = "is_default")]
    pub pmpo: L1Map<exch::Perp, Px>,
    #[serde(skip_serializing_if = "is_default")]
    pub pmep: L1Map<exch::Perp, Px>,
    #[serde(skip_serializing_if = "is_default")]
    pub psro: L1Map<exch::Perp, exch::Spot>,
    #[serde(skip_serializing_if = "is_default")]
    pub mpcg: L1Map<ReferenceOracleKey, small::ErrDurGuard>,
}

#[derive(Ser, Default, PartialEq)]

pub struct StarUserState {
    pub r: bool,
    pub b: bool,
}

#[derive(Ser, Default, PartialEq)]
pub struct StarState {
    pub r#as: L1Map<User, Option<StarUserState>>,
    pub mes: L1Map<exch::Perp, exch::Perp>,
}

#[derive(Ser, PartialEq)]
pub struct Hip3Schema {
    pub name: String,
    pub full_name: String,
    pub deployer: exch::Hip3Deployer,
    #[serde(skip_serializing_if = "is_default")]
    pub oracle_updater: Option<User>,
    #[serde(skip_serializing_if = "is_default")]
    pub fee_recipient: Option<User>,
    #[serde(skip_serializing_if = "is_default")]
    pub asset_to_oi_cap: L1Map<exch::Perp, Ntl>,
    #[serde(skip_serializing_if = "is_default")]
    pub sub_deployers: L1Map<votes::OutcomeSubDeployerActionVariant, BTreeSet<User>>,
}

/// Deployer fee state of a HIP-3 dex; the layout is that of RE-002-i11389-p12-clearinghouse-rmp (MainOrHip3 has 0x130 bytes).
#[derive(Ser, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum GrowthMode { Enabled, Disabled, Blocked }
#[derive(Ser, PartialEq)]
pub struct Hip3DeployerFee { pub fs: f64, pub gm: GrowthMode }
#[derive(Ser, PartialEq)]
pub struct Hip3DeployerFeeState { pub df: Hip3DeployerFee, pub lct: Option<Time> }

#[derive(Ser, PartialEq)]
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
        #[serde(skip_serializing_if = "is_default")]
        ss: StarState,
        #[serde(skip_serializing_if = "is_default")]
        hip3_backstop_liquidator_state: exch::Hip3BackstopLiquidatorState,
        #[serde(skip_serializing_if = "indexmap::IndexMap::is_empty")]
        df: indexmap::IndexMap<u64, Hip3DeployerFeeState>,
    },
}

pub use crate::usdc_scale::UsdcNtlScale;

#[derive(Ser, Clone, Copy, PartialEq)]
pub struct MaxLeverage(pub NonZeroU8);


/// The open orders of every user. The node writes it inside the Clearinghouse writer in one code region (module of its own there: `ootbook`).
#[cfg(not(ootbook))]
#[derive(Ser, Default, PartialEq)]
pub struct OpenOrderTracker { pub user_to_data: crate::exch::SeqMap<User, book::UserData> }
#[cfg(ootbook)]
pub use book::OpenOrderTracker;

#[derive(Ser, PartialEq)]
pub struct UserStates {
    pub user_to_state: crate::exch::SeqMap<User, crate::book::PerpUserState>,
    pub users_with_positions: BTreeSet<User>,
    pub check_all_users_for_liquidatables: bool,
    pub asset_to_oi_szi: L1Map<exch::Perp, Szi>,
    pub open_order_tracker: OpenOrderTracker,
    pub ar: crate::trackers::AbstractionReturns,
}

#[derive(Ser, PartialEq)]
pub struct Clearinghouse {
    pub meta: trackers::PerpMeta,
    pub user_states: trackers::UserStates,
    pub oracle: Oracle,
    pub total_net_deposit: Ntli,
    pub total_non_bridge_deposit: Ntl,
    pub perform_auto_deleveraging: bool,
    pub adl_shortfall_remaining: Ntl,
    pub bridge2_withdraw_fee: UsdcNtl,
    pub daily_exchange_scaled_and_raw_vlms: book::DailyScaledAndRawVlms,
    pub halted_assets: BTreeSet<exch::Perp>,
    pub override_max_signed_distances_from_oracle: L1Map<exch::Perp, f64>,
    pub max_withdraw_leverage: MaxLeverage,
    pub last_set_global_time: Time,
    pub lnsgt: Time,
    pub usdc_ntl_scale: UsdcNtlScale,
    pub isolated_external: L1Map<exch::Perp, f64>,
    pub isolated_oracle: L1Map<exch::Perp, f64>,
    pub moh: MainOrHip3,
    pub znfn: Ntl,
}


#[derive(Ser, PartialEq)]
pub struct Template {
    pub r: trackers::TemplateRole,
    pub n: String,
    pub d: String,
    pub k: L1Map<String, votes::KeywordHint>,
}

#[derive(Ser, Default, PartialEq)]
pub struct SettledOutcomeHistory {
    pub sotq: exch::FastSeqMap<exch::SettledOutcome, exch::SettledQuestion>,
    pub sots: exch::FastSeqMap<exch::SettledOutcome, exch::SettledOutcomeSpec>,
    pub sqts: exch::FastSeqMap<exch::SettledQuestion, exch::SettledQuestionSpec>,
    pub sqp: VecDeque<exch::SettledOutcome>,
    pub sqpq: VecDeque<exch::SettledQuestion>,
}

#[derive(Ser, PartialEq, Default)]
pub struct TemplateTracker {
    pub ntt: L1Map<votes::TemplateId, Template>,
}


#[derive(Ser)]
pub struct OutcomeTracker {
    pub nou: exch::Outcome,
    pub nqu: exch::Question,
    #[serde(skip_serializing_if = "is_default")]
    pub fs: f64,
    #[serde(skip_serializing_if = "is_default")]
    pub l: bool,
    #[serde(skip_serializing_if = "is_default")]
    pub ndo: u64,
    #[serde(skip_serializing_if = "is_default", rename = "mut")]
    pub mut_val: u64,
    #[serde(skip_serializing_if = "is_default")]
    pub uoa: bool,
    pub mdo: u64,
    pub mdod: u64,
    pub mnd: u64,
    pub mao: u64,
    pub mnao: u64,
    pub mnaq: u64,
    #[serde(skip_serializing_if = "is_default")]
    pub den: bool,
    #[serde(skip_serializing_if = "is_default")]
    pub tem: TemplateTracker,
    #[serde(skip_serializing_if = "is_default")]
    pub dts: L1Map<User, exch::DeployerState>,
    pub utd: BTreeSet<Token>,
    pub tto: exch::FastSeqMap<Token, exch::Outcome>,
    #[serde(skip_serializing_if = "is_default")]
    pub otq: exch::FastSeqMap<exch::Outcome, exch::Question>,
    pub ots: exch::FastSeqMap<exch::Outcome, exch::OutcomeSpec>,
    #[serde(skip_serializing_if = "is_default")]
    pub qts: exch::FastSeqMap<exch::Question, exch::QuestionSpec>,
}
