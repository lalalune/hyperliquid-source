//! Exchange state records: reserves, outcome markets, client order ids, sub-accounts and priority gas.
use super::*;
use votes::OutcomeSubDeployerActionVariant;
use indexmap::IndexMap;
use std::hash::{BuildHasher, Hash};
use std::num::NonZeroU64;
use std::collections::BTreeSet;

macro_rules! ids { ($t:ty: $($n:ident),*) => { $( #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct $n(pub $t); )* } }
ids!(usize: Outcome, SettledOutcome, Question, SettledQuestion, Perp, Spot);
ids!(u64: FpDecimal, ReserveIndex, ScaledVlm, RawVlm);
#[derive(Clone, Copy)] pub struct Share(pub Wei);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct Hip3Deployer(pub Address);
#[derive(Clone, Copy, PartialEq, Eq, Hash)] pub struct Cloid(pub H128);
/// An insertion-ordered map stored as a sequence of pairs; a repeated key is an error.
#[derive(Clone)]
pub struct SeqMap<K, V, S = std::hash::RandomState>(pub IndexMap<K, V, S>);
/// The variant for small integer keys.
pub type FastSeqMap<K, V> = SeqMap<K, V, rustc_hash::FxBuildHasher>;

/// One value for each of the two reserve legs.
#[derive(Clone)] pub struct LegMap<T>(pub [T; 2]);
/// Borrow rate as a piecewise linear function of utilization.
#[derive(Clone)] pub struct RateCurve {
    pub min_rate: FpDecimal, pub max_rate: FpDecimal,
    pub kink_rate: FpDecimal, pub kink_utilization: FpDecimal,
}
#[derive(Clone)] pub struct OutcomeSideSpec { pub t: Token, pub n: String }
#[derive(Clone)] pub struct OutcomeSpec { pub s: votes::SideMap<OutcomeSideSpec>, pub n: String, pub d: String, pub D: Option<User>, pub f: f64 }
#[derive(Clone)] pub struct SettledOutcomeSpec { pub o: OutcomeSpec, pub f: f64, pub d: String }
#[derive(Clone)] pub struct QuestionSpec { pub N: String, pub D: String, pub u: Outcome, pub o: BTreeSet<Outcome>, pub so: BTreeSet<SettledOutcome> }
#[derive(Clone)] pub struct SettledQuestionSpec { pub N: String, pub D: String, pub u: SettledOutcome, pub o: BTreeSet<SettledOutcome> }
#[derive(Clone)] pub struct SubAccountTracker {
    pub user_to_sub_accounts: SeqMap<User, Vec<records::SubAccount>>,
    pub sub_account_to_master: SeqMap<User, User>,
}
#[derive(Clone)] pub struct UserCloidTracker {
    pub oid_to_cloid: FastSeqMap<Oid, Cloid>,
    pub cloid_to_oid: SeqMap<Cloid, Oid>,
}
#[derive(Clone)] pub struct CloidTracker { pub user_trackers: SeqMap<User, UserCloidTracker> }
#[derive(Clone)] pub struct Hip3BackstopLiquidatorState { pub user_to_deposit: SeqMap<User, u64> }
#[derive(Clone)] pub struct UserTokenLegState { pub basis: Wei, pub share: Share }
#[derive(Clone)] pub struct PriorityGasPaid { pub w: Wei, pub u: Wei, pub C: Ntli, pub P: Ntli }
#[derive(Clone)] pub struct ReserveLegState { pub total_share: Share, pub mint_cap: Wei, pub u: Wei, pub index: ReserveIndex }
#[derive(Clone)] pub struct UserBalance { pub t: Wei, pub h: Wei, pub e: Wei }
#[derive(Clone)] pub struct UserTokenState { pub V: ScaledVlm, pub U: Wei, pub C: Wei, pub r: Wei, pub F: Wei, pub T: Wei }
#[derive(Clone)] pub struct Reserve {
    pub last_index_update_time: Time, pub t: Wei, pub P: Wei, pub pc: Wei,
    pub M: Option<NonZeroU64>, pub m: Option<NonZeroU64>, pub leg_to_state: LegMap<ReserveLegState>,
    pub yearly_rate_curve: RateCurve, pub oracle_px: UsdcPx, pub ltv: Option<u64>,
}

ids!(usize: BoleToken);
#[derive(Clone, Copy)] pub struct Boms(pub f64);
#[derive(Clone, Copy)] pub struct RawLeverage(pub std::num::NonZeroU32);
#[derive(Clone)] pub struct FeeRateMap { a: f64, b: f64, c: f64, d: f64 }
/// Dynamic exchange limits keyed by a time bucket.
#[derive(Clone)] pub struct BucketLimits { pub n: usize, pub m: NonZeroU64 }
#[derive(Clone)] pub struct BucketCounter { pub n: u64, pub t: Time }
#[derive(Clone)] pub struct LiquidationCounters { pub t: u64, pub s: u64, pub c: u64, pub u: u64, pub l: u64 }
#[derive(Clone)] pub struct AbstractionCounters {
    pub p: u64, pub m: u64, pub l: u64, pub L: u64, pub M: LiquidationCounters, pub b: LiquidationCounters, pub c: LiquidationCounters, pub s: BucketCounter, pub t: BucketCounter,
}
#[derive(Clone)] pub struct ExchangeCounters { pub tn: u64, pub vn: u64, pub tc: u64, pub sc: u64, pub to: u64, pub so: u64, pub ac: AbstractionCounters, pub ad: u64 }
/// Funding paid by one position.
#[derive(Clone)] pub struct CumFunding { pub all_time: Ntli, pub since_open: Ntli, pub since_change: Ntli }
#[derive(Clone)] pub enum Leverage { Cross(RawLeverage), Isolated { leverage: RawLeverage, raw_usd: Ntli } }
#[derive(Clone)] pub struct Position { pub szi: Szi, pub leverage: Leverage, pub M: votes::MarginTableId, pub cum_funding: CumFunding, pub entry_ntl: Ntl }
#[derive(Clone)] pub struct BackstopLiquidatorTokenParams { pub p: Option<UsdcPx>, pub P: Option<UsdcPx>, pub c: Option<UsdcNtl> }
#[derive(Clone)] pub struct Reserves { pub p: bool, pub t: FpDecimal, pub u: L1Map<BoleToken, Reserve> }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Date(pub std::num::NonZeroI32);
#[derive(Clone)] pub struct VipFees { pub ntl_cutoff: UsdcNtl, pub rates: FeeRateMap, pub staking_keep_frac_for_referrer: f64 }
#[derive(Clone)] pub struct GossipPriorityParams { pub gm: u64 }
#[derive(Clone)] pub struct PriorityRateDelayParams { pub d: Duration, pub D: Duration, pub r: f64, pub b: Option<Duration>, pub a: bool, pub A: Option<Duration> }
#[derive(Clone)] pub struct GossipPriorityGasAuction { pub a: small::GasAuction, pub cw: Option<NodeIp>, pub pw: Option<NodeIp> }
#[derive(Clone)] pub struct GossipPriorityGasAuctions(pub Vec<GossipPriorityGasAuction>);
#[derive(Clone)] pub struct PriorityTracker { pub gpa: Option<GossipPriorityGasAuctions>, pub gpc: Option<GossipPriorityParams>, pub pgp: SeqMap<User, PriorityGasPaid>, pub prp: Option<PriorityRateDelayParams>, pub mdb: Wei }
#[derive(Clone)] pub enum DisabledState { Na, UserDisabled, ValidatorDisabled, Manual }
#[derive(Clone)] pub struct Hip3State { pub last_settlement_time: Time, pub deploy_time: Time, pub n_reserve_deployments_used: u64, pub disabled_state: DisabledState, pub m: bool }
#[derive(Clone)] pub struct Hip3BackstopLiquidatorParams { pub mode: Option<votes::LiquidatorMode>, pub half_life: Option<Duration>, pub max_slippage: f64, pub max_n_depositors: u64 }
#[derive(Clone)] pub struct ReferralState { pub time_referred: Time }
#[derive(Clone)] pub struct ReferrerState {
    pub code: String, pub n_remaining_in_bucket: u64,
    pub referral_states: L1Map<User, ReferralState>, pub bucket: u64,
    pub n_per_bucket: u64,
}
#[derive(Clone)] pub struct Annotation {
    pub last_update_time: Time, pub category: String, pub description: String,
    pub display_name: Option<String>, pub keywords: Vec<String>,
}
#[derive(Clone)] pub struct BackstopLiquidator { pub eh: Option<Duration>, pub er: SeqMap<BoleToken, BackstopLiquidatorTokenParams> }
#[derive(Clone)] pub struct TokenGenesis { pub user_balances: L1Map<User, Wei>, pub existing_token_balances: L1Map<Token, Wei>, pub blacklist_users: BTreeSet<User> }
#[derive(Clone)] pub struct LocusMisc { pub apw: Apw, pub ape: bool, pub tse: bool, pub mts: u64, pub nts: u64, pub uts: L1Map<User, u64>, pub scri: bool }
/// `apw`: a duration that defaults to 0.4 s, also when the whole `msc` is missing (RE-008-locus-msc-fields-115).
#[derive(Clone, Copy)] pub struct Apw(pub Duration);
#[derive(Clone)] pub struct FeeTrial { pub b: Option<FeeRateMap>, pub n: Option<FeeRateMap>, pub e: Date }
#[derive(Clone)] pub struct UserFeeState { pub r: Option<FeeRateMap>, pub b: Boms, pub t: Option<FeeTrial>, pub s: f64 }
