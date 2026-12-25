//! Derived clone of the exchange state. The types follow RE-008-fam-a-order-decoders (`state/l`), without their decoders.
#![allow(dead_code, non_snake_case, non_camel_case_types, unused_macros)]
use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl std::hash::Hash for H160 { fn hash<H: std::hash::Hasher>(&self, h: &mut H) { h.write(&self.0) } }
/// A 16-byte identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H128(pub [u8; 16]);
impl std::hash::Hash for H128 { fn hash<H: std::hash::Hasher>(&self, h: &mut H) { h.write(&self.0) } }

/// A 20-byte account address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub H160);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash32(pub [u8; 32]);
/// 256-bit integer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);
#[derive(Clone, Copy)] pub struct Signature { pub r: U256, pub s: U256, pub v: u8 }

/// `base/src/l1_map`: sorted ring up to 64 rows, tree above that.
#[derive(Clone)]
enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
#[derive(Clone)]
pub struct L1Map<K, V> { store: Store<K, V> }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct User(pub Address);
#[derive(Clone, Copy)]
pub struct NRounds(pub u64);
macro_rules! unsigned_qty {
    ($private:ident, $public:ident) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $private(u64);

        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $public(pub $private);
    };
}
unsigned_qty!(WeiPriv, Wei);
unsigned_qty!(SzPriv, Sz);
unsigned_qty!(NtlPriv, Ntl);
unsigned_qty!(UsdcNtlPriv, UsdcNtl);
/// The signed counterpart.
macro_rules! signed_qty {
    ($private:ident, $public:ident) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $private(i64);

        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $public(pub $private);
    };
}
signed_qty!(NtliPriv, Ntli);
signed_qty!(SziPriv, Szi);
#[derive(Clone)]
pub struct UserDelegation { pub a: u64, pub b: u64, pub c: u64 }
#[derive(Clone)]
pub struct EpochDelegation {
    pub current: Wei,
    pub lazy_min: Wei,
    pub lazy_epoch_round: NRounds,
}
#[derive(Clone)]
pub struct ValidatorState { pub total_delegated: Wei, pub delegator_to_epoch_delegation: L1Map<User, EpochDelegation> }
#[derive(Clone)]
pub struct Delegations { pub user_to_delegations: L1Map<User, L1Map<User, UserDelegation>>, pub validator_to_state: L1Map<User, ValidatorState> }

/// `chrono::NaiveDateTime` as its callers see it: 12 bytes with a nonzero date word.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime { date: std::num::NonZeroI32, secs: u32, nanos: u32 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InnerTime(DateTime);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(InnerTime);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidator(pub Address);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CSigner(pub Address);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Round(pub u64);
#[derive(Clone, Copy)] pub struct VoteWeight(pub u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct BridgeEpoch(pub u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Unvalidated<T>(pub T);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum NodeIp { Ip(std::net::Ipv4Addr) }
pub mod staking {
    use super::*;
    #[derive(Clone)] pub struct ValidatorState { pub delegations: L1Map<User, Wei>, pub hot_user: User, pub cold_user: User }
    #[derive(Clone)] pub struct EpochState { pub validator_states: L1Map<Validator, ValidatorState>, pub start_time: Time }
    #[derive(Clone)] pub struct Staking {
        pub epoch_states: L1Map<BridgeEpoch, EpochState>, pub active_epoch: BridgeEpoch, pub cur_epoch_state: EpochState, pub cur_epoch: BridgeEpoch,
        pub epoch_duration_seconds: std::num::NonZeroU64, pub allowed_validators: std::collections::BTreeSet<Validator>,
    }
}
#[derive(Clone)] pub struct CValidatorProfile { pub node_ip: NodeIp, pub name: String, pub description: String, pub delegations_disabled: bool, pub commission_bps: u64, pub signer: CSigner }
#[derive(Clone)] pub struct Stake { pub effective: Wei, pub target: Wei }
#[derive(Clone)] pub struct CValidatorStakes { pub max_n_validators: Option<usize>, pub validator_to_stake: L1Map<CValidator, Stake>, pub hv: std::collections::BTreeSet<CValidator> }
#[derive(Clone)] pub struct CValidatorState { pub register_time: Time, pub last_signer_change_time: Time, pub delegations_blocked: bool }
#[derive(Clone)] pub struct RetiredSigner { pub validator: CValidator, pub last_epoch_round: Round }
#[derive(Clone)] pub struct EpochValues<V> { pub initial_round: Round, pub round_to_val: L1Map<Round, V> }
/// Rounds between two epoch changes; never zero.
#[derive(Clone, Copy)] pub struct EpochPeriod(pub std::num::NonZeroU64);
#[derive(Clone)] pub struct EpochTracker<V> { pub epoch_values: EpochValues<V>, pub current: V, pub period: EpochPeriod, pub n_keep: usize, pub current_round: Round }
#[derive(Clone)] pub struct Withdrawal { pub user: User, pub wei: Wei }
#[derive(Clone)] pub struct TotalWithdrawal { pub wei: Wei, pub n: usize }
#[derive(Clone)] pub struct PendingWithdrawals { pub queue: L1Map<Time, Vec<Withdrawal>>, pub user_to_total_withdrawal: L1Map<User, TotalWithdrawal> }
#[derive(Clone)] pub enum VoteChoice { Yes, No, Abstain }
#[derive(Clone)] pub enum ProposalCategory { Constitutional, Electoral, Ecosystem, Accelerated }
#[derive(Clone)] pub struct Vote { pub choice: VoteChoice, pub weight: VoteWeight }
#[derive(Clone)] pub struct Proposal {
    pub title: String, pub description: String, pub end: Time, pub votes: L1Map<User, Vote>, pub proposer: User, pub quorum: VoteWeight, pub category: ProposalCategory,
}
#[derive(Clone)] pub struct BucketGuard(BucketGuardInner);
#[derive(Clone)] pub struct BucketGuardInner { last_bucket: u64, bucket_millis: std::num::NonZeroU64 }

/// Votes on one key: who voted for which value, and whether a quorum settled it.
#[derive(Clone)] pub enum QuorumStatus<V> { Q(V), N }
#[derive(Clone)] pub struct ValueState<A: Ord, B: Ord, S> { pub vks: L1Map<A, S>, pub hvs: L1Map<B, S> }
#[derive(Clone)]
pub struct UniqueKeyState<V: Ord, A: Ord, B: Ord, S> { pub qst: QuorumStatus<V>, pub vts: L1Map<V, ValueState<A, B, S>> }
#[derive(Clone)]
pub struct VoteTrackerInner<P, K: Ord, V: Ord, A: Ord, B: Ord, S> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V, A, B, S>> }
#[derive(Clone)]
pub struct VoteTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S>(VoteTrackerInner<P, K, V, A, B, S>);
/// A voter type with no values: the tracker leaves that side empty.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum NoVoter {}
#[derive(Clone)] pub struct NoopHardQuorumPolicy;
#[derive(Clone)] pub struct ColdHardQuorumPolicy;
#[derive(Clone)] pub struct HardQuorum { pub q: f64, pub i: f64 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Nonce(pub u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct UserNonce { pub u: H160, pub n: Nonce }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct UserUsd { pub user: H160, pub usd: u64 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct L1Hash(pub Hash32);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Validator(pub Hash32);

/// Seconds as a float: zero or a positive finite value.
#[derive(Clone, Copy)]
pub struct Duration(f64);
#[derive(Clone)]
pub struct SignatureTracker<H: Ord>(VoteTrackerInner<HardQuorum, u64, H, CValidator, Validator, Signature>);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct AbciDigest(pub Hash32);
#[derive(Clone)] pub struct HashHardQuorum<H> { pub h: H, pub a: L1Map<H160, Signature>, pub b: L1Map<CValidator, Signature> }
#[derive(Clone)] pub struct HardforkHashTracker<H> { pub q: bool, pub l: Option<H> }
#[derive(Clone)] pub struct HeightTime { pub t: Time }
#[derive(Clone)] pub struct HashSignatureTracker<H: Ord> {
    pub tracker: SignatureTracker<H>, pub qrs: Vec<(u64, HashHardQuorum<H>)>, pub highest_quorum_height: u64,
    pub htm: L1Map<u64, HeightTime>, pub adu: Duration, pub h: HardforkHashTracker<H>,
}

/// Stake a user holds outside any delegation, and how long it stays locked.
#[derive(Clone)] pub struct StakingUserState { pub b: Wei, pub l: Time }
type AddressVotes = VoteTracker<NoopHardQuorumPolicy, H160, (), H160, NoVoter, Time>;
/// The chain's validator staking state.
#[derive(Clone)] pub struct CStaking {
    pub stakes: EpochTracker<CValidatorStakes>, pub allowed_validators: std::collections::BTreeSet<CValidator>, pub allow_all_validators: bool,
    pub broadcasters: std::collections::BTreeSet<User>, pub validator_to_profile: L1Map<CValidator, CValidatorProfile>, pub delegations: Delegations,
    pub proposals: L1Map<User, Proposal>, pub stakes_decay_bucket_guard: BucketGuard, pub jailed_signers: EpochTracker<std::collections::BTreeSet<CSigner>>,
    pub jvt: AddressVotes, pub jail_until: L1Map<CSigner, Time>, pub signer_to_last_manual_unjail_time: L1Map<CSigner, Time>,
    pub retired_signers: L1Map<CSigner, RetiredSigner>, pub native_token_reserve: Option<Wei>,
    pub stage_reward_bucket_guard: BucketGuard, pub validator_to_staged_rewards: L1Map<CValidator, Wei>, pub distribute_reward_bucket_guard: BucketGuard,
    pub user_states: L1Map<User, StakingUserState>, pub pending_withdrawals: PendingWithdrawals, pub self_delegation_requirement: Wei,
    pub disabled_validators: std::collections::BTreeSet<CValidator>, pub disabled_node_ips: std::collections::BTreeSet<NodeIp>,
    pub validator_to_state: L1Map<CValidator, CValidatorState>, pub lsc: Time,
    pub gms: Duration, pub vms: Duration,
}

pub mod small;
pub mod bridge;
pub mod agents;
pub mod votes;
pub mod records;
pub mod exch;
pub mod book;
pub mod trackers;
pub mod oracle_hip3;
mod spot_evm;
pub mod locus;
pub mod misc;
pub mod exchange;
#[path = "../../../RE-001-i3912-outcome-deploy-clone/probe/src/action.rs"]
#[allow(dead_code, non_camel_case_types, non_snake_case)]
pub mod action;
#[path = "../../../RE-001-i3912-outcome-deploy-clone/probe/src/l1_map.rs"]
#[allow(dead_code)]
pub mod l1_map;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct Token(pub u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct TwapId(pub u64);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct Oid(pub u64);
/// The same for quantities that are never zero.
macro_rules! nonzero_qty {
    ($private:ident, $public:ident) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $private(std::num::NonZeroU64);

        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $public(pub $private);
    };
}
nonzero_qty!(PxPriv, Px);
nonzero_qty!(UsdcPxPriv, UsdcPx);
/// Spot sizes and prices, distinct from the perpetual ones of the same names.
pub mod spot_qty { use super::*; unsigned_qty!(SzPriv, Sz); nonzero_qty!(PxPriv, Px); }

#[inline(never)]
fn snapshot(e: &exchange::Exchange) -> Box<exchange::Exchange> { Box::new(e.clone()) }
#[cfg(not(feature = "maps"))]
mod vcall {
    use std::hint::black_box;
    pub fn boxed<T: Clone>(value: &T) -> Box<T> { Box::new(value.clone()) }
    pub fn assign<T: Clone>(value: &T, place: &mut T) { black_box(1u8); *place = value.clone(); }
    pub fn list<T: Clone>(values: &Vec<T>) -> Vec<T> { values.clone() }
}
fn main() {
    std::hint::black_box(snapshot as fn(&exchange::Exchange) -> Box<exchange::Exchange>);
    type O = action::OutcomeDeployOperation;
    std::hint::black_box(vcall::boxed::<O> as *const ());
    std::hint::black_box(vcall::assign::<O> as *const ());
    std::hint::black_box(vcall::list::<O> as *const ());
}

/// Clones of maps whose rows are plain copies, without the rest of the exchange state.
#[cfg(feature = "maps")]
fn main() {
    fn keep<T: Clone>() { std::hint::black_box(T::clone as fn(&T) -> T); }
    keep::<exch::SeqMap<exch::Perp, oracle_hip3::Hip3DeployerFeeState>>();
    keep::<exch::SeqMap<User, exch::AbstractionCounters>>();
    // The other maps with plain rows fill the unit: with these two alone the core is inlined before it is optimized.
    keep::<exch::SeqMap<User, User>>(); keep::<exch::SeqMap<Address, User>>(); keep::<exch::SeqMap<User, exch::PriorityGasPaid>>();
    keep::<exch::SeqMap<User, (Address, Time)>>(); keep::<exch::SeqMap<Oid, book::BookOrderKey>>(); keep::<exch::SeqMap<exch::Perp, Ntl>>();
    keep::<exch::SeqMap<exch::Perp, f64>>(); keep::<exch::SeqMap<Token, exch::Outcome>>(); keep::<exch::SeqMap<exch::Cloid, Oid>>();
    keep::<exch::SeqMap<Oid, exch::Cloid>>(); keep::<exch::SeqMap<exch::Outcome, exch::Question>>(); keep::<exch::SeqMap<User, u64>>();
}
