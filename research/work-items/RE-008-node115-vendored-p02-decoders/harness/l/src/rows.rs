//! Records and map rows read by the state decoders that no earlier harness instantiated.
use super::*;

/// Votes whose signatures are kept as received. The field names are those of the other trackers.
#[derive(De)] #[serde(bound(deserialize = "P: Deserialize<'de>, K: Deserialize<'de> + Ord, V: Deserialize<'de> + Ord, A: Deserialize<'de> + Ord, B: Deserialize<'de> + Ord, S: Deserialize<'de>"))]
pub struct RawSignatureTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V, A, B, S>> }
#[derive(De)] #[serde(bound(deserialize = "P: Deserialize<'de>, K: Deserialize<'de> + Ord, V: Deserialize<'de> + Ord, A: Deserialize<'de> + Ord, B: Deserialize<'de> + Ord, S: Deserialize<'de>"))]
pub struct RawTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S>(pub RawSignatureTracker<P, K, V, A, B, S>);
/// The order of votes is not observable here; only that the type has one.
macro_rules! any_order { ($($t:ty),*) => { $(
    impl PartialEq for $t { fn eq(&self, o: &Self) -> bool { self.cmp(o).is_eq() } }
    impl Eq for $t {}
    impl PartialOrd for $t { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
    impl Ord for $t { #[inline(never)] fn cmp(&self, o: &Self) -> std::cmp::Ordering { code(&std::mem::discriminant(self)).cmp(&code(&std::mem::discriminant(o))) } }
)* } }
fn code<T: std::hash::Hash>(t: &T) -> u64 { use std::hash::Hasher; let mut h = rustc_hash::FxHasher::default(); t.hash(&mut h); h.finish() }
any_order!(votes::VoteGlobalAction, votes::ValidatorL1VoteAction);

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct L1TxHash(pub Hash32);
#[derive(De)] pub struct ActionTracker { pub eti: Time, pub vtr: VoteTracker<HardQuorum, (), (), CValidator, CValidator, ()>, pub qre: bool, pub sta: Standing }
#[derive(De)] pub struct PublisherVisorVersionReport { pub version: Option<H160>, pub time: Time }
#[derive(De)] pub struct FirewallEntry { pub name: String, pub allowed: bool }
#[derive(De)] pub enum GrowthMode { Enabled, Disabled }
#[derive(De)] pub struct Hip3DeployerFee { pub fs: f64, pub gm: GrowthMode }
#[derive(De)] pub struct Hip3DeployerFeeState { pub df: Hip3DeployerFee, pub lct: Option<Time> }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct ReadPrecompileInput { pub input: bytes::Bytes, pub gas_limit: u64 }
#[derive(De)] pub enum ReadPrecompileResult { Ok { gas_used: u64, bytes: bytes::Bytes }, OutOfGas, Error, UnexpectedError }

/// State records stored next to each other; each is read through the sequence reader of its parent.
#[derive(De)] pub struct ExchangeParts {
    pub a: HashSignatureTracker<L1Hash>, pub b: HashSignatureTracker<AbciDigest>, pub c: bridge::Bridge2, pub d: CStaking, pub e: staking::Staking,
    pub f: exch::SubAccountTracker, pub g: Option<small::GasAuction>, pub h: trackers::FeeTracker, pub i: trackers::AgentTracker, pub j: exch::CloidTracker,
    pub k: oracle_hip3::Clearinghouse, pub l: spot_evm::SpotClearinghouse, pub m: oracle_hip3::OutcomeTracker, pub n: PendingWithdrawals,
    pub o: VoteTrackerInner<NoopHardQuorumPolicy, H160, (), H160, NoVoter, Time>, pub p: RawTracker<ColdHardQuorumPolicy, (), votes::VoteGlobalAction, User, User, Signature>,
}
/// Per-validator tracker of L1 votes: the text "struct ValidatorL1VoteTracker with 4 elements" and the field names
/// prune_bucket_guard, at2, active and hc are in #115. The two fields of the hard policy are not named in #115; ours.
#[derive(De)] pub struct ValidatorHardPolicy { pub q: f64, pub i: f64 }
#[derive(De)] pub struct ValidatorL1VoteTracker {
    pub prune_bucket_guard: BucketGuard, #[serde(default)] pub at2: L1Map<votes::ValidatorL1VoteAction, ActionTracker>, pub active: bool, pub hc: ValidatorHardPolicy,
}
/// Delayed actions: the record and its six field names are those read by #115 (see RE-002-node115-serde-family-b).
/// The element of delayed_actions is a stand-in here; the sequence reader of the parent only sees the record size.
#[derive(De)] pub struct ActionDelayer {
    pub delayed_actions: L1Map<Time, Vec<serde::de::IgnoredAny>>, pub user_to_n_delayed_actions: L1Map<User, usize>, #[serde(default)] pub ldb: L1Map<User, Time>,
    pub n_total_delayed_actions: usize, pub max_n_delayed_actions: usize, #[serde(default = "unit_scale")] pub delay_scale: f64,
}
fn unit_scale() -> f64 { 1.0 }
/// The same records in a longer parent, where the sequence reader keeps each field's reader out of line.
#[derive(De)] pub struct ExchangeTail {
    pub h: trackers::FeeTracker, pub i: trackers::AgentTracker, pub j: exch::CloidTracker, pub k: oracle_hip3::Clearinghouse, pub l: spot_evm::SpotClearinghouse,
    pub m: oracle_hip3::OutcomeTracker, pub n: PendingWithdrawals, pub p: RawTracker<ColdHardQuorumPolicy, (), votes::VoteGlobalAction, User, User, Signature>,
    pub a: HashSignatureTracker<L1Hash>, pub b: HashSignatureTracker<AbciDigest>, pub c: bridge::Bridge2, pub d: CStaking, pub e: staking::Staking,
    pub f: exch::SubAccountTracker, pub q: records::Hip3Limits, pub r: book::TwapTracker<book::PerpMarket>, pub s: exch::BucketLimits, pub t: exch::ExchangeCounters,
    pub u: ValidatorL1VoteTracker, pub v: Option<Duration>, pub w: oracle_hip3::ValidatorL1StreamTracker, pub x: ActionDelayer,
}
#[derive(De)] pub struct SmallParts { pub a: Szi, pub b: book::Side, pub c: exch::BackstopLiquidator, pub d: Px, pub e: Duration, pub f: Oid, pub g: oracle_hip3::MainOrHip3, pub h: book::FeeUserState }

pub fn run(b: &[u8]) {
    use_it::<ExchangeParts>(b); use_it::<Vec<ExchangeParts>>(b); use_it::<ExchangeTail>(b);
    use_it::<SmallParts>(b); use_it::<Vec<SmallParts>>(b);
    use_it::<RawTracker<ColdHardQuorumPolicy, (), votes::VoteGlobalAction, User, User, Signature>>(b);
    // A second instance gives the field reader of RawSignatureTracker a second caller, as the trackers of #115 do.
    use_it::<RawTracker<ColdHardQuorumPolicy, UserNonce, Hash32, Validator, NoVoter, ()>>(b);
    use_it::<L1Map<votes::ValidatorL1VoteAction, ActionTracker>>(b);
    use_it::<L1Map<L1TxHash, Proposal>>(b);
    use_it::<L1Map<CValidator, PublisherVisorVersionReport>>(b);
    use_it::<L1Map<std::net::Ipv4Addr, FirewallEntry>>(b);
    use_it::<L1Map<exch::Perp, Hip3DeployerFeeState>>(b);
    use_it::<L1Map<ReadPrecompileInput, ReadPrecompileResult>>(b);
    use_it::<L1Map<Address, L1Map<ReadPrecompileInput, ReadPrecompileResult>>>(b);
    use_it::<L1Map<User, exch::AbstractionCounters>>(b);
    use_it::<L1Map<exch::Spot, records::ReserveAccumulator>>(b);
    use_it::<L1Map<votes::MarginTableId, trackers::MarginTableSerde>>(b);
    use_it::<L1Map<Address, trackers::Vault>>(b);
    use_it::<L1Map<Oid, book::TriggerOrder<book::SpotMarket>>>(b);
    use_it::<L1Map<Oid, book::UntriggeredOrder<book::SpotMarket>>>(b);
    use_it::<L1Map<Px, book::Level<book::PerpMarket>>>(b);
    use_it::<L1Map<spot_qty::Px, book::Level<book::SpotMarket>>>(b);
    use_it::<L1Map<Hash32, ValueState<Validator, CValidator, Signature>>>(b);
    use_it::<L1Map<NodeIp, u64>>(b);
    use_it::<L1Map<NodeIp, Time>>(b);
}
