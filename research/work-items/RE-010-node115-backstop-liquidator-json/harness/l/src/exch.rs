//! Exchange state records: reserves, outcome markets, client order ids, sub-accounts and priority gas.
use super::*;
use votes::OutcomeSubDeployerActionVariant;
use indexmap::IndexMap;
use std::hash::{BuildHasher, Hash};
use std::num::NonZeroU64;
use std::collections::BTreeSet;

macro_rules! ids { ($t:ty: $($n:ident),*) => { $( #[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)] pub struct $n(pub $t); )* } }
ids!(usize: Outcome, SettledOutcome, Question, SettledQuestion, Perp, Spot);
ids!(u64: FpDecimal, ReserveIndex, ScaledVlm, RawVlm);
#[derive(De, Clone, Copy, Default)] pub struct Share(pub Wei);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct Hip3Deployer(pub Address);
#[derive(De, Clone, Copy, PartialEq, Eq, Hash)] pub struct Cloid(pub H128);
/// An insertion-ordered map stored as a sequence of pairs; a repeated key is an error.
pub struct SeqMap<K, V, S = std::hash::RandomState>(pub IndexMap<K, V, S>);
impl<K, V, S: Default> Default for SeqMap<K, V, S> { fn default() -> Self { SeqMap(IndexMap::default()) } }
/// The variant for small integer keys.
pub type FastSeqMap<K, V> = SeqMap<K, V, rustc_hash::FxBuildHasher>;
impl<'de, K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: Default + BuildHasher> Deserialize<'de> for SeqMap<K, V, S> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Pairs<K, V, S>(PhantomData<(K, V, S)>);
        impl<'de, K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: Default + BuildHasher> Visitor<'de> for Pairs<K, V, S> {
            type Value = SeqMap<K, V, S>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "a sequenced map") }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<SeqMap<K, V, S>, A::Error> {
                let mut map = IndexMap::with_capacity_and_hasher(cautious::<(K, V)>(a.size_hint()), S::default());
                while let Some((k, v)) = a.next_element()? {
                    if map.insert(k, v).is_some() { return Err(de::Error::custom("duplicate key".to_string())); }
                }
                Ok(SeqMap(map))
            }
        }
        d.deserialize_seq(Pairs(PhantomData))
    }
}

/// One value for each of the two reserve legs.
#[derive(De)] pub struct LegMap<T>(pub [T; 2]);
/// Borrow rate as a piecewise linear function of utilization.
#[derive(De, Default)] #[serde(default)] pub struct RateCurve {
    #[serde(rename = "i", alias = "min_rate")] pub min_rate: FpDecimal, #[serde(rename = "a", alias = "max_rate")] pub max_rate: FpDecimal,
    #[serde(rename = "k", alias = "kink_rate")] pub kink_rate: FpDecimal, #[serde(rename = "u", alias = "kink_utilization")] pub kink_utilization: FpDecimal,
}
#[derive(De)] pub struct OutcomeSideSpec { pub t: Token, pub n: String }
#[derive(De)] pub struct OutcomeSpec { pub s: votes::SideMap<OutcomeSideSpec>, pub n: String, #[serde(default)] pub d: String, #[serde(default)] pub D: Option<User>, #[serde(default)] pub f: f64 }
#[derive(De)] pub struct SettledOutcomeSpec { pub o: OutcomeSpec, pub f: f64, pub d: String }
#[derive(De)] pub struct QuestionSpec { pub N: String, pub D: String, pub u: Outcome, pub o: BTreeSet<Outcome>, #[serde(default)] pub so: BTreeSet<SettledOutcome> }
#[derive(De)] pub struct SettledQuestionSpec { pub N: String, pub D: String, pub u: SettledOutcome, pub o: BTreeSet<SettledOutcome> }
#[derive(De)] pub struct DeployerState { pub at: Time, pub ndo: u64, pub vnm: String, pub a: bool, #[serde(default)] pub sd: L1Map<OutcomeSubDeployerActionVariant, BTreeSet<User>> }
#[derive(De)] pub struct SubAccountTracker {
    pub user_to_sub_accounts: SeqMap<User, Vec<records::SubAccount>>,
    pub sub_account_to_master: SeqMap<User, User>,
}
#[derive(De)] pub struct UserCloidTracker {
    #[serde(rename = "o", alias = "oid_to_cloid")] pub oid_to_cloid: FastSeqMap<Oid, Cloid>,
    #[serde(rename = "c", alias = "cloid_to_oid")] pub cloid_to_oid: SeqMap<Cloid, Oid>,
}
#[derive(De)] pub struct CloidTracker { pub user_trackers: SeqMap<User, UserCloidTracker> }
#[derive(De, Default)] pub struct Hip3BackstopLiquidatorState { pub user_to_deposit: SeqMap<User, u64> }
#[derive(De)] pub struct UserTokenLegState { #[serde(rename = "b", alias = "basis", default)] pub basis: Wei, #[serde(rename = "s", alias = "share", default)] pub share: Share }
#[derive(De)] pub struct PriorityGasPaid { #[serde(default)] pub w: Wei, #[serde(default)] pub u: Wei, #[serde(default)] pub C: Ntli, #[serde(default)] pub P: Ntli }
#[derive(De)] pub struct ReserveLegState { #[serde(rename = "t", alias = "total_share", default)] pub total_share: Share, #[serde(rename = "m", alias = "mint_cap", default)] pub mint_cap: Wei, #[serde(default)] pub u: Wei, #[serde(rename = "i", alias = "index")] pub index: ReserveIndex }
#[derive(De)] pub struct UserBalance { #[serde(default)] pub t: Wei, #[serde(default)] pub h: Wei, #[serde(default)] pub e: Wei }
#[derive(De)] pub struct UserTokenState { #[serde(default)] pub V: ScaledVlm, #[serde(default)] pub U: Wei, #[serde(default)] pub C: Wei, #[serde(default)] pub r: Wei, #[serde(default)] pub F: Wei, #[serde(default)] pub T: Wei }
#[derive(De)] pub struct Reserve {
    #[serde(rename = "T", alias = "last_index_update_time", default)] pub last_index_update_time: Time, #[serde(default)] pub t: Wei, #[serde(default)] pub P: Wei, #[serde(default)] pub pc: Wei,
    #[serde(default)] pub M: Option<NonZeroU64>, #[serde(default)] pub m: Option<NonZeroU64>, #[serde(rename = "l", alias = "leg_to_state")] pub leg_to_state: LegMap<ReserveLegState>,
    #[serde(rename = "y", alias = "yearly_rate_curve")] pub yearly_rate_curve: RateCurve, #[serde(rename = "o", alias = "oracle_px")] pub oracle_px: UsdcPx, #[serde(rename = "v", alias = "ltv")] pub ltv: Option<u64>,
}

ids!(usize: BoleToken);
#[derive(De, Clone, Copy, Default)] pub struct Boms(pub f64);
#[derive(De, Clone, Copy)] pub struct RawLeverage(pub std::num::NonZeroU32);
/// The stored form of [`FeeRateMap`].
#[derive(De)] pub struct FeeRateMapSerde(pub [f64; 4]);
#[derive(De, Default)] #[serde(from = "FeeRateMapSerde")] pub struct FeeRateMap([f64; 4]);
impl From<FeeRateMapSerde> for FeeRateMap { fn from(x: FeeRateMapSerde) -> Self { let [a, b, c, d] = x.0; FeeRateMap([a, b, c, d]) } }
/// Dynamic exchange limits keyed by a time bucket.
#[derive(De)] pub struct BucketLimits { #[serde(default)] pub n: usize, pub m: NonZeroU64 }
#[derive(De, Default)] #[serde(default)] pub struct BucketCounter { pub n: u64, pub t: Time }
#[derive(De, Default)] #[serde(default)] pub struct LiquidationCounters { pub t: u64, pub s: u64, pub c: u64, pub u: u64, pub l: u64 }
#[derive(De, Default)] pub struct AbstractionCounters {
    #[serde(default)] pub p: u64, #[serde(default)] pub m: u64, #[serde(default)] pub l: u64, #[serde(default)] pub L: u64, #[serde(default)] pub M: LiquidationCounters, #[serde(default)] pub b: LiquidationCounters, #[serde(default)] pub c: LiquidationCounters, #[serde(default)] pub s: BucketCounter, #[serde(default)] pub t: BucketCounter,
}
#[derive(De, Default)] pub struct ExchangeCounters { #[serde(default)] pub tn: u64, #[serde(default)] pub vn: u64, #[serde(default)] pub tc: u64, #[serde(default)] pub sc: u64, #[serde(default)] pub to: u64, #[serde(default)] pub so: u64, #[serde(default)] pub ac: AbstractionCounters, #[serde(default)] pub ad: u64 }
/// Funding paid by one position.
#[derive(De, Default)] #[serde(default)] pub struct CumFunding { #[serde(rename = "a", alias = "all_time")] pub all_time: Ntli, #[serde(rename = "o", alias = "since_open")] pub since_open: Ntli, #[serde(rename = "c", alias = "since_change")] pub since_change: Ntli }
#[derive(De)] pub enum Leverage { #[serde(rename = "C", alias = "Cross")] Cross(RawLeverage), #[serde(rename = "I", alias = "Isolated")] Isolated { #[serde(rename = "l", alias = "leverage")] leverage: RawLeverage, #[serde(rename = "u", alias = "raw_usd")] raw_usd: Ntli } }
impl Default for Leverage { fn default() -> Self { Leverage::Cross(RawLeverage(std::num::NonZeroU32::new(20).unwrap())) } }
#[derive(De)] pub struct Position { #[serde(rename = "s", alias = "szi", default)] pub szi: Szi, #[serde(rename = "l", alias = "leverage", default)] pub leverage: Leverage, #[serde(default = "table_20")] pub M: votes::MarginTableId, #[serde(rename = "f", alias = "cum_funding", default)] pub cum_funding: CumFunding, #[serde(rename = "e", alias = "entry_ntl", default)] pub entry_ntl: Ntl }
fn table_20() -> votes::MarginTableId { votes::MarginTableId(std::num::NonZeroU32::new(20).unwrap()) }
#[derive(De)] pub struct BackstopLiquidatorTokenParams { #[serde(default)] pub p: Option<UsdcPx>, #[serde(default)] pub P: Option<UsdcPx>, #[serde(default)] pub c: Option<UsdcNtl> }
#[derive(De)] pub struct Reserves { #[serde(default)] pub u: bool, #[serde(rename = "p", alias = "pif")] pub pif: FpDecimal, #[serde(rename = "t", alias = "ttr")] pub token_to_reserve: L1Map<BoleToken, Reserve> }
/// `chrono::NaiveDate` as its callers see it: one nonzero word.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct NaiveDate(std::num::NonZeroI32);
impl<'de> Deserialize<'de> for NaiveDate {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = NaiveDate;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a formatted date string") }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<NaiveDate, E> { parse_date(v).map_err(E::custom) }
        }
        d.deserialize_str(V)
    }
}
#[inline(never)]
fn parse_date(v: &str) -> Result<NaiveDate, &'static str> { v.parse::<i32>().ok().and_then(std::num::NonZeroI32::new).map(NaiveDate).ok_or("input contains invalid characters") }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Date(pub NaiveDate);
#[derive(De)] pub struct VipFees { pub ntl_cutoff: UsdcNtl, pub rates: FeeRateMap, #[serde(default)] pub staking_keep_frac_for_referrer: f64 }
fn thousand() -> u64 { 1_000 }
#[derive(De)] pub struct GossipPriorityParams { pub gm: u64 }
impl Default for GossipPriorityParams { fn default() -> Self { Self { gm: 5 } } }
impl Default for PriorityRateDelayParams { fn default() -> Self { Self { d: Duration(0.01), D: Duration(0.4), r: 0.0008, b: None, a: false, A: None } } }
#[derive(De)] pub struct PriorityRateDelayParams { pub d: Duration, pub D: Duration, pub r: f64, #[serde(default)] pub b: Option<Duration>, #[serde(default)] pub a: bool, #[serde(default)] pub A: Option<Duration> }
#[derive(De)] pub struct GossipPriorityGasAuction { pub a: small::GasAuction, pub cw: Option<NodeIp>, pub pw: Option<NodeIp> }
#[derive(De)] pub struct GossipPriorityGasAuctions(pub Vec<GossipPriorityGasAuction>);
#[derive(De)] pub struct PriorityTracker { pub gpa: Option<GossipPriorityGasAuctions>, #[serde(default)] pub gpc: GossipPriorityParams, #[serde(default)] pub pgp: SeqMap<User, PriorityGasPaid>, #[serde(default)] pub prp: PriorityRateDelayParams, #[serde(default)] pub mdb: Wei }
#[derive(De, Default)] pub enum DisabledState { #[default] Na, UserDisabled, ValidatorDisabled, #[serde(rename = "m")] Manual }
#[derive(De)] pub struct Hip3State { pub last_settlement_time: Time, #[serde(default)] pub deploy_time: Time, #[serde(default)] pub n_reserve_deployments_used: u64, #[serde(default)] pub disabled_state: DisabledState, #[serde(default)] pub m: bool }
#[derive(De, Default)] pub enum LiquidatorMode { #[serde(rename = "e")] Enable, #[serde(rename = "x")] Exclude, #[default] #[serde(rename = "d")] Disable }
#[derive(De)] pub struct Hip3BackstopLiquidatorParams { #[serde(rename = "m", default)] pub mode: LiquidatorMode, pub half_life: Option<Duration>, #[serde(default)] pub max_slippage: f64, #[serde(default = "thousand")] pub max_n_depositors: u64 }
#[derive(De)] pub struct ReferralState { #[serde(rename = "t", alias = "time_referred", default)] pub time_referred: Time }
#[derive(De)] pub struct ReferrerState {
    #[serde(rename = "c", alias = "code", default)] pub code: String, #[serde(rename = "n", alias = "n_remaining_in_bucket", default)] pub n_remaining_in_bucket: u64,
    #[serde(rename = "s", alias = "referral_states", default)] pub referral_states: L1Map<User, ReferralState>, #[serde(rename = "b", alias = "bucket", default)] pub bucket: u64,
    #[serde(rename = "n_per_bucket", alias = "override_n_per_bucket", default)] pub n_per_bucket: u64,
}
#[derive(De)] pub struct Annotation {
    #[serde(rename = "l", alias = "last_update_time", default)] pub last_update_time: Time, #[serde(rename = "c", alias = "category", default)] pub category: String, #[serde(rename = "d", alias = "description", default)] pub description: String,
    #[serde(rename = "n", alias = "display_name", default)] pub display_name: Option<String>, #[serde(rename = "k", alias = "keywords", default)] pub keywords: Vec<String>,
}
#[derive(De)] pub struct BackstopLiquidator { #[serde(rename = "e", alias = "eh", default)] pub eh: Option<Duration>, #[serde(default)] pub er: SeqMap<BoleToken, BackstopLiquidatorTokenParams> }
#[derive(De)] pub struct TokenGenesis { pub user_balances: L1Map<User, Wei>, pub existing_token_balances: L1Map<Token, Wei>, #[serde(default)] pub blacklist_users: BTreeSet<User> }
#[derive(De, Default)] pub struct LocusMisc { #[serde(default = "apw")] pub apw: Duration, #[serde(default)] pub ape: bool, #[serde(default)] pub tse: bool, #[serde(default)] pub mts: u64, #[serde(default)] pub nts: u64, #[serde(default)] pub uts: L1Map<User, u64>, #[serde(default)] pub scri: bool }
fn apw() -> Duration { Duration::new(0.4).unwrap() }
#[derive(De)] pub struct FeeTrial { #[serde(default)] pub b: FeeRateMap, #[serde(default)] pub n: FeeRateMap, pub e: Date }
#[derive(De)] pub struct UserFeeState { #[serde(default)] pub r: Option<FeeRateMap>, #[serde(default)] pub b: Boms, #[serde(default)] pub t: Option<FeeTrial>, #[serde(default)] pub s: f64 }
fn both<T: de::DeserializeOwned>(b: &[u8]) { use_it::<T>(b); use_it::<Option<T>>(b); }
pub fn run(b: &[u8]) {
    both::<RateCurve>(b); both::<FeeTrial>(b); both::<UserFeeState>(b); both::<OutcomeSideSpec>(b); both::<OutcomeSpec>(b); both::<SettledOutcomeSpec>(b);
    both::<QuestionSpec>(b); both::<SettledQuestionSpec>(b); both::<DeployerState>(b); both::<SubAccountTracker>(b);
    both::<CloidTracker>(b); both::<Hip3BackstopLiquidatorState>(b); both::<UserTokenLegState>(b); both::<PriorityGasPaid>(b); both::<ReserveLegState>(b); both::<UserBalance>(b); both::<UserTokenState>(b); both::<Reserve>(b);
    both::<BucketLimits>(b); both::<BucketCounter>(b); both::<LiquidationCounters>(b); both::<AbstractionCounters>(b); both::<ExchangeCounters>(b); both::<CumFunding>(b); both::<Leverage>(b); both::<Position>(b); both::<BackstopLiquidatorTokenParams>(b); both::<Reserves>(b); both::<VipFees>(b); both::<GossipPriorityParams>(b); both::<PriorityRateDelayParams>(b); both::<GossipPriorityGasAuction>(b); both::<GossipPriorityGasAuctions>(b); both::<PriorityTracker>(b); both::<DisabledState>(b); both::<Hip3State>(b); both::<Hip3BackstopLiquidatorParams>(b); both::<ReferralState>(b); both::<ReferrerState>(b); both::<Annotation>(b); both::<BackstopLiquidator>(b); both::<TokenGenesis>(b); both::<LocusMisc>(b);
}

/// Ballast: it keeps the generic items of this module in a codegen unit of their own. Nothing here is compared.
#[cfg(feature = "ballast")]
pub fn ballast<const Z: usize>(mut x: u64) -> u64 {
    macro_rules! ten { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
    #[inline(never)] fn seed<const Z: usize>() -> u64 { std::hint::black_box(3) }
    macro_rules! heavy { ($($f:ident)*) => { $( #[inline(never)] fn $f<const Z: usize>(mut x: u64) -> u64 { ten!{ten!{ten!{ x = x.rotate_left(5) ^ seed::<Z>(); }}} x } )* $( x = $f::<Z>(x); )* } }
    heavy!(a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 a16 a17 a18 a19 b0 b1 b2 b3 b4 b5 b6 b7 b8 b9 b10 b11 b12 b13 b14 b15 b16 b17 b18 b19);
    x
}
