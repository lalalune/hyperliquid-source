//! Exchange state records: reserves, outcome markets, client order ids, sub-accounts and priority gas.
use super::*;
use votes::OutcomeSubDeployerActionVariant;
use indexmap::IndexMap;
use std::hash::{BuildHasher, Hash};
use std::num::NonZeroU64;
use std::collections::BTreeSet;

macro_rules! ids { ($t:ty: $($n:ident),*) => { $( #[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)] pub struct $n(pub $t); )* } }
ids!(usize: Outcome, SettledOutcome, Question, SettledQuestion, Perp, Spot);
ids!(u64: FpDecimal, ReserveIndex, ScaledVlm, RawVlm);
#[derive(Ser, Clone, Copy, Default, PartialEq)] pub struct Share(pub Wei);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct Hip3Deployer(pub Address);
#[derive(Ser, Clone, Copy, PartialEq, Eq, Hash)] pub struct Cloid(pub H128);
/// An insertion-ordered map stored as a sequence of pairs; a repeated key is an error.
pub struct SeqMap<K, V, S = std::hash::RandomState>(pub IndexMap<K, V, S>);
impl<K: Eq + Hash, V: PartialEq, S: BuildHasher> PartialEq for SeqMap<K, V, S> { fn eq(&self, other: &Self) -> bool { self.0 == other.0 } }
impl<K: Serialize, V: Serialize, S> Serialize for SeqMap<K, V, S> { fn serialize<Z: Serializer>(&self, s: Z) -> Result<Z::Ok, Z::Error> { indexmap::map::serde_seq::serialize(&self.0, s) } }
impl<K, V, S: Default> Default for SeqMap<K, V, S> { fn default() -> Self { SeqMap(IndexMap::with_hasher(S::default())) } }
/// The variant for small integer keys.
pub type FastSeqMap<K, V> = SeqMap<K, V, rustc_hash::FxBuildHasher>;


/// One value for each of the two reserve legs.
#[derive(Ser, PartialEq)] pub struct LegMap<T>(pub [T; 2]);
/// Borrow rate as a piecewise linear function of utilization.
#[derive(Ser, Default, PartialEq)]  pub struct RateCurve {
    #[serde(rename = "i", skip_serializing_if = "is_default")] pub min_rate: FpDecimal, #[serde(rename = "a", skip_serializing_if = "is_default")] pub max_rate: FpDecimal,
    #[serde(rename = "k", skip_serializing_if = "is_default")] pub kink_rate: FpDecimal, #[serde(rename = "u", skip_serializing_if = "is_default")] pub kink_utilization: FpDecimal,
}
#[derive(Ser, PartialEq)] pub struct OutcomeSideSpec { pub t: Token, pub n: String }
#[derive(Ser, PartialEq)] pub struct OutcomeSpec { pub s: votes::SideMap<OutcomeSideSpec>, pub n: String, #[serde(skip_serializing_if = "is_default")] pub d: String, #[serde(skip_serializing_if = "is_default")] pub D: Option<User>, #[serde(skip_serializing_if = "is_default")] pub f: f64 }
#[derive(Ser, PartialEq)] pub struct SettledOutcomeSpec { pub o: OutcomeSpec, pub f: f64, pub d: String }
#[derive(Ser, PartialEq)] pub struct QuestionSpec { pub N: String, pub D: String, pub u: Outcome, pub o: BTreeSet<Outcome>, #[serde(skip_serializing_if = "is_default")] pub so: BTreeSet<SettledOutcome> }
#[derive(Ser, PartialEq)] pub struct SettledQuestionSpec { pub N: String, pub D: String, pub u: SettledOutcome, pub o: BTreeSet<SettledOutcome> }
#[derive(Ser, PartialEq)] pub struct DeployerState { pub at: Time, pub ndo: u64, pub vnm: String, pub a: bool, #[serde(skip_serializing_if = "is_default")] pub sd: L1Map<OutcomeSubDeployerActionVariant, BTreeSet<User>> }
#[derive(Ser, PartialEq)] pub struct SubAccountTracker {
    pub user_to_sub_accounts: SeqMap<User, Vec<records::SubAccount>>,
    pub sub_account_to_master: SeqMap<User, User>,
}
#[derive(Ser, PartialEq)] pub struct UserCloidTracker {
    #[serde(rename = "o")] pub oid_to_cloid: FastSeqMap<Oid, Cloid>,
    #[serde(rename = "c")] pub cloid_to_oid: SeqMap<Cloid, Oid>,
}
#[derive(Ser, PartialEq)] pub struct CloidTracker { pub user_trackers: SeqMap<User, UserCloidTracker> }
#[derive(Ser, Default, PartialEq)] pub struct Hip3BackstopLiquidatorState { pub user_to_deposit: SeqMap<User, u64> }
#[derive(Ser, PartialEq)] pub struct UserTokenLegState { #[serde(rename = "b", skip_serializing_if = "is_default")] pub basis: Wei, #[serde(rename = "s", skip_serializing_if = "is_default")] pub share: Share }
#[derive(Ser, PartialEq)] pub struct PriorityGasPaid { #[serde(skip_serializing_if = "is_default")] pub w: Wei, #[serde(skip_serializing_if = "is_default")] pub u: Wei, #[serde(skip_serializing_if = "is_default")] pub C: Ntli, #[serde(skip_serializing_if = "is_default")] pub P: Ntli }
#[derive(Ser, PartialEq)] pub struct ReserveLegState { #[serde(rename = "t", skip_serializing_if = "is_default")] pub total_share: Share, #[serde(rename = "m", skip_serializing_if = "is_default")] pub mint_cap: Wei, #[serde(skip_serializing_if = "is_default")] pub u: Wei, #[serde(rename = "i")] pub index: ReserveIndex }
#[derive(Ser, PartialEq)] pub struct UserBalance { #[serde(skip_serializing_if = "is_default")] pub t: Wei, #[serde(skip_serializing_if = "is_default")] pub h: Wei, #[serde(skip_serializing_if = "is_default")] pub e: Wei }
#[derive(Ser, PartialEq)] pub struct UserTokenState { #[serde(skip_serializing_if = "is_default")] pub V: ScaledVlm, #[serde(skip_serializing_if = "is_default")] pub U: Wei, #[serde(skip_serializing_if = "is_default")] pub C: Wei, #[serde(skip_serializing_if = "is_default")] pub r: Wei, #[serde(skip_serializing_if = "is_default")] pub F: Wei, #[serde(skip_serializing_if = "is_default")] pub T: Wei }
#[derive(Ser, PartialEq)] pub struct Reserve {
    #[serde(rename = "T", skip_serializing_if = "is_default")] pub last_index_update_time: Time, #[serde(skip_serializing_if = "is_default")] pub t: Wei, #[serde(skip_serializing_if = "is_default")] pub P: Wei, #[serde(skip_serializing_if = "is_default")] pub pc: Wei,
    #[serde(skip_serializing_if = "is_default")] pub M: Option<NonZeroU64>, #[serde(skip_serializing_if = "is_default")] pub m: Option<NonZeroU64>, #[serde(rename = "l")] pub leg_to_state: LegMap<ReserveLegState>,
    #[serde(rename = "y", skip_serializing_if = "is_default")] pub yearly_rate_curve: RateCurve, #[serde(rename = "o")] pub oracle_px: UsdcPx, #[serde(rename = "v", skip_serializing_if = "is_default")] pub ltv: Option<u64>,
}

ids!(usize: BoleToken);
#[derive(Ser, Clone, Copy, Default, PartialEq)] pub struct Boms(pub f64);
#[derive(Ser, Clone, Copy, PartialEq)] pub struct RawLeverage(pub std::num::NonZeroU32);
/// The stored form of [`FeeRateMap`].
#[derive(Ser, PartialEq)] pub struct FeeRateMapSerde(pub [f64; 4]);
#[derive(Ser, PartialEq)]  pub struct FeeRateMap { a: f64, b: f64, c: f64, d: f64 }
impl From<FeeRateMapSerde> for FeeRateMap { fn from(x: FeeRateMapSerde) -> Self { let [a, b, c, d] = x.0; FeeRateMap { a, b, c, d } } }
/// Dynamic exchange limits keyed by a time bucket.
#[derive(Ser, PartialEq)] pub struct BucketLimits { #[serde(skip_serializing_if = "is_default")] pub n: usize, pub m: NonZeroU64 }
#[derive(Ser, Default, PartialEq)]  pub struct BucketCounter { pub n: u64, pub t: Time }
#[cfg(feature = "counters-module")]
pub use crate::counters::{AbstractionCounters, LiquidationCounters};
#[cfg(not(feature = "counters-module"))]
#[derive(Ser, Default, PartialEq)]  pub struct LiquidationCounters { #[serde(skip_serializing_if = "is_default")] pub t: u64, #[serde(skip_serializing_if = "is_default")] pub s: u64, #[serde(skip_serializing_if = "is_default")] pub c: u64, #[serde(skip_serializing_if = "is_default")] pub u: u64, #[serde(skip_serializing_if = "is_default")] pub l: u64 }
#[cfg(not(feature = "counters-module"))]
#[derive(Ser, Default, PartialEq)] pub struct AbstractionCounters {
    #[serde(skip_serializing_if = "is_default")] pub p: u64, #[serde(skip_serializing_if = "is_default")] pub m: u64, #[serde(skip_serializing_if = "is_default")] pub l: u64, #[serde(skip_serializing_if = "is_default")] pub L: u64, #[serde(skip_serializing_if = "is_default")] pub M: LiquidationCounters, #[serde(skip_serializing_if = "is_default")] pub b: LiquidationCounters, #[serde(skip_serializing_if = "is_default")] pub c: LiquidationCounters, #[serde(skip_serializing_if = "is_default")] pub s: BucketCounter, #[serde(skip_serializing_if = "is_default")] pub t: BucketCounter,
}
#[derive(Ser, Default, PartialEq)] pub struct ExchangeCounters { #[serde(skip_serializing_if = "is_default")] pub tn: u64, #[serde(skip_serializing_if = "is_default")] pub vn: u64, #[serde(skip_serializing_if = "is_default")] pub tc: u64, #[serde(skip_serializing_if = "is_default")] pub sc: u64, #[serde(skip_serializing_if = "is_default")] pub to: u64, #[serde(skip_serializing_if = "is_default")] pub so: u64, #[serde(skip_serializing_if = "is_default")] pub ac: AbstractionCounters, #[serde(skip_serializing_if = "is_default")] pub ad: u64 }
/// Funding paid by one position.
#[derive(Ser, Default, PartialEq)]  pub struct CumFunding { #[serde(rename = "a", skip_serializing_if = "is_default")] pub all_time: Ntli, #[serde(rename = "o", skip_serializing_if = "is_default")] pub since_open: Ntli, #[serde(rename = "c", skip_serializing_if = "is_default")] pub since_change: Ntli }
#[derive(Ser, PartialEq)] pub enum Leverage { #[serde(rename = "C")] Cross(RawLeverage), #[serde(rename = "I")] Isolated { #[serde(rename = "l")] leverage: RawLeverage, #[serde(rename = "u")] raw_usd: Ntli } }
impl Default for Leverage { fn default() -> Self { Leverage::Cross(RawLeverage(std::num::NonZeroU32::new(20).unwrap())) } }
#[derive(Ser, PartialEq)] pub struct Position { #[serde(rename = "s", skip_serializing_if = "is_default")] pub szi: Szi, #[serde(rename = "l", skip_serializing_if = "is_default")] pub leverage: Leverage,  #[serde(skip_serializing_if = "is_table_20")] pub M: votes::MarginTableId, #[serde(rename = "f", skip_serializing_if = "is_default")] pub cum_funding: CumFunding, #[serde(rename = "e", skip_serializing_if = "is_default")] pub entry_ntl: Ntl }
fn is_table_20(m: &votes::MarginTableId) -> bool { *m == table_20() }
fn table_20() -> votes::MarginTableId { votes::MarginTableId(std::num::NonZeroU32::new(20).unwrap()) }
#[derive(Ser, PartialEq)] pub struct BackstopLiquidatorTokenParams { #[serde(skip_serializing_if = "is_default")] pub p: Option<UsdcPx>, #[serde(skip_serializing_if = "is_default")] pub P: Option<UsdcPx>, #[serde(skip_serializing_if = "is_default")] pub c: Option<UsdcNtl> }
#[derive(Ser, PartialEq)] pub struct Reserves { #[serde(rename = "p")] pub p: bool, #[serde(rename = "t")] pub t: FpDecimal, #[serde(skip_serializing_if = "is_default")] pub u: L1Map<BoleToken, Reserve> }
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Date(pub std::num::NonZeroI32);
#[derive(Ser, PartialEq)] pub struct VipFees { pub ntl_cutoff: UsdcNtl, pub rates: FeeRateMap, #[serde(skip_serializing_if = "is_default")] pub staking_keep_frac_for_referrer: f64 }
#[derive(Ser, PartialEq)] pub struct GossipPriorityParams { pub gm: u64 }
#[derive(Ser, PartialEq)] pub struct PriorityRateDelayParams { pub d: Duration, pub D: Duration, pub r: f64, #[serde(skip_serializing_if = "is_default")] pub b: Option<Duration>, #[serde(skip_serializing_if = "is_default")] pub a: bool, #[serde(skip_serializing_if = "is_default")] pub A: Option<Duration> }
#[derive(Ser, PartialEq)] pub struct GossipPriorityGasAuction { pub a: small::GasAuction, pub cw: Option<NodeIp>, pub pw: Option<NodeIp> }
#[derive(Ser, PartialEq)] pub struct GossipPriorityGasAuctions(pub Vec<GossipPriorityGasAuction>);
#[derive(Ser, PartialEq)] pub struct PriorityTracker { #[serde(skip_serializing_if = "is_default")] pub gpa: Option<GossipPriorityGasAuctions>, #[serde(skip_serializing_if = "is_default")] pub gpc: Option<GossipPriorityParams>, #[serde(skip_serializing_if = "is_default")] pub pgp: SeqMap<User, PriorityGasPaid>, #[serde(skip_serializing_if = "is_default")] pub prp: Option<PriorityRateDelayParams>, #[serde(rename = "gp", skip_serializing_if = "is_default")] pub mdb: Wei }
#[derive(Ser, Default, PartialEq)] pub enum DisabledState { #[default] Na, UserDisabled, ValidatorDisabled, #[serde(rename = "m")] Manual }
#[derive(Ser, PartialEq)] pub struct Hip3State { pub last_settlement_time: Time, #[serde(skip_serializing_if = "is_default")] pub deploy_time: Time, #[serde(skip_serializing_if = "is_default")] pub n_reserve_deployments_used: u64, #[serde(skip_serializing_if = "is_default")] pub disabled_state: DisabledState, #[serde(skip_serializing_if = "is_default")] pub m: bool }
#[derive(Ser, PartialEq)] pub struct Hip3BackstopLiquidatorParams { #[serde(rename = "m", skip_serializing_if = "is_default")] pub mode: Option<votes::LiquidatorMode>, #[serde(skip_serializing_if = "is_default")] pub half_life: Option<Duration>, #[serde(skip_serializing_if = "is_default")] pub max_slippage: f64, #[serde(skip_serializing_if = "is_default")] pub max_n_depositors: u64 }
#[derive(Ser, PartialEq)] pub struct ReferralState { #[serde(rename = "t", skip_serializing_if = "is_default")] pub time_referred: Time }
#[derive(Ser, PartialEq)] pub struct ReferrerState {
    #[serde(rename = "c", skip_serializing_if = "is_default")] pub code: String, #[serde(rename = "n", skip_serializing_if = "is_default")] pub n_remaining_in_bucket: u64,
    #[serde(rename = "s", skip_serializing_if = "is_default")] pub referral_states: L1Map<User, ReferralState>, #[serde(rename = "b", skip_serializing_if = "is_default")] pub bucket: u64,
    #[serde(rename = "n_per_bucket", skip_serializing_if = "is_default")] pub n_per_bucket: u64,
}
#[derive(Ser, PartialEq)] pub struct Annotation {
    #[serde(rename = "l", skip_serializing_if = "is_default")] pub last_update_time: Time, #[serde(rename = "c", skip_serializing_if = "is_default")] pub category: String, #[serde(rename = "d", skip_serializing_if = "is_default")] pub description: String,
    #[serde(rename = "n", skip_serializing_if = "is_default")] pub display_name: Option<String>, #[serde(rename = "k", skip_serializing_if = "is_default")] pub keywords: Vec<String>,
}
#[derive(Ser, PartialEq)] pub struct BackstopLiquidator { #[serde(rename = "e", skip_serializing_if = "is_default")] pub eh: Option<Duration>, #[serde(skip_serializing_if = "is_default")] pub er: SeqMap<BoleToken, BackstopLiquidatorTokenParams> }
#[derive(Ser, PartialEq)] pub struct TokenGenesis { pub user_balances: L1Map<User, Wei>, pub existing_token_balances: L1Map<Token, Wei>, #[serde(skip_serializing_if = "is_default")] pub blacklist_users: BTreeSet<User> }
#[derive(Ser, Default, PartialEq)] pub struct LocusMisc {  pub apw: Duration, #[serde(skip_serializing_if = "is_default")] pub ape: bool, #[serde(skip_serializing_if = "is_default")] pub tse: bool, #[serde(skip_serializing_if = "is_default")] pub mts: u64, #[serde(skip_serializing_if = "is_default")] pub nts: u64, #[serde(skip_serializing_if = "is_default")] pub uts: L1Map<User, u64>, #[serde(skip_serializing_if = "is_default")] pub scri: bool }
fn apw() -> Duration { Duration::new(0.4).unwrap() }
#[derive(Ser, PartialEq)] pub struct FeeTrial { #[serde(skip_serializing_if = "is_default")] pub b: Option<FeeRateMap>, #[serde(skip_serializing_if = "is_default")] pub n: Option<FeeRateMap>, pub e: Date }
#[derive(Ser, PartialEq)] pub struct UserFeeState { #[serde(skip_serializing_if = "is_default")] pub r: Option<FeeRateMap>, #[serde(skip_serializing_if = "is_default")] pub b: Boms, #[serde(skip_serializing_if = "is_default")] pub t: Option<FeeTrial>, #[serde(skip_serializing_if = "is_default")] pub s: f64 }

pub fn run() {
    all::<RateCurve>();
    all::<FeeTrial>();
    all::<UserFeeState>();
    all::<OutcomeSideSpec>();
    all::<OutcomeSpec>();
    all::<SettledOutcomeSpec>();
    all::<QuestionSpec>();
    all::<SettledQuestionSpec>();
    all::<DeployerState>();
    all::<SubAccountTracker>();
    all::<CloidTracker>();
    all::<Hip3BackstopLiquidatorState>();
    all::<UserTokenLegState>();
    all::<PriorityGasPaid>();
    all::<ReserveLegState>();
    all::<UserBalance>();
    all::<UserTokenState>();
    all::<Reserve>();
    all::<BucketLimits>();
    all::<BucketCounter>();
    // LiquidationCounters is serialized only as a field of AbstractionCounters (one caller: its encoder is inlined into serialize_field).
    all::<AbstractionCounters>();
    all::<ExchangeCounters>();
    // all::<CumFunding>(); (left out: a second caller keeps it out of line)
    // all::<Leverage>();
    all::<Position>();
    all::<BackstopLiquidatorTokenParams>();
    all::<Reserves>();
    all::<VipFees>();
    all::<GossipPriorityParams>();
    all::<PriorityRateDelayParams>();
    all::<GossipPriorityGasAuction>();
    all::<GossipPriorityGasAuctions>();
    all::<PriorityTracker>();
    all::<DisabledState>();
    all::<Hip3State>();
    all::<Hip3BackstopLiquidatorParams>();
    all::<ReferralState>();
    all::<ReferrerState>();
    all::<Annotation>();
    all::<BackstopLiquidator>();
    all::<TokenGenesis>();
    all::<LocusMisc>();
}
