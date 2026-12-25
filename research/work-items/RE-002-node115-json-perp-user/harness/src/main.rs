#![forbid(unsafe_code)]
#![allow(dead_code, unexpected_cfgs)]
#![recursion_limit = "512"]
//! Records of the saved node #115 state written through rmp-serde 1.3.0. The program is compiled, never run.
//! The types are those of RE-002-node115-state-tree-writers; `roots.rs` chooses the parts of the state that are written.
use serde::{Serialize, Serializer};
use serde::Serialize as Ser;
/// The fixed-size values are those of primitive-types 0.12.2, whose serde side is impl-serde 0.4.0.
pub use primitive_types::{H128, H160, H256 as Hash32, U256};
/// A 20-byte account address.
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub H160);

#[derive(Ser, Clone, Copy, PartialEq)] pub struct Signature { pub r: U256, pub s: U256, pub v: u8 }

#[cfg(l1book)]
pub use book::L1Map;
#[cfg(not(l1book))]
pub use l1_map::L1Map;
#[cfg(not(l1book))]
mod l1_map;
/// Weight: a body of plain statements that keeps the unit of its module apart from the others.
macro_rules! w1 { ($x:ident) => { black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); black_box($x); } }
macro_rules! w2 { ($x:ident) => { w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); w1!($x); } }
macro_rules! w3 { ($x:ident) => { w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); w2!($x); } }
macro_rules! weight { ($name:ident) => { #[inline(never)] pub fn $name(x: u64) { use std::hint::black_box; w3!(x); w3!(x); w3!(x); w3!(x); w3!(x); w3!(x); w3!(x); w3!(x); } } }
#[cfg(w_hash)] macro_rules! weight_fn { ($name:ident) => { #[inline(never)] fn $name(x: u64) { use std::hint::black_box; w3!(x); w3!(x); w3!(x); w3!(x); w3!(x); w3!(x); w3!(x); w3!(x); } } }
pub mod defaults;
#[cfg(tifmod)] pub mod tif { use serde::Serialize as Ser; include!("tif.rs"); #[cfg(w_tif)] weight!(heavy); }
#[cfg(coremod)] pub mod order_core { use super::*; use book::*; use serde::Serialize as Ser; #[cfg(partmod)] include!("order_parts.rs"); include!("order_core.rs"); #[cfg(w_core)] weight!(heavy); }
#[cfg(cloidmod)] pub mod cloid { use serde::Serialize as Ser; use primitive_types::H128; #[derive(Ser, Clone, Copy, PartialEq, Eq, Hash)] pub struct Cloid(pub H128); #[cfg(w_cloid)] weight!(heavy); }
#[cfg(w_hash)] pub trait Weight { fn heavy(x: u64); }
#[cfg(w_hash)] impl Weight for H128 { weight_fn!(heavy); }
#[cfg(sidemod)] pub mod side { use serde::Serialize as Ser; include!("side.rs"); #[cfg(w_side)] weight!(heavy); }
pub mod time;
use defaults::is_default;
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct User(pub Address);
#[derive(Ser, Clone, Copy, PartialEq)]
pub struct NRounds(pub u64);
macro_rules! unsigned_qty {
    ($private:ident, $public:ident) => {
        #[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
        pub struct $private(u64);

        #[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
        pub struct $public(pub $private);
    };
}
unsigned_qty!(WeiPriv, Wei);
unsigned_qty!(SzPriv, Sz);
unsigned_qty!(NtlPriv, Ntl);
unsigned_qty!(UsdcNtlPriv, UsdcNtl);
unsigned_qty!(BigNtlPriv, UsdcBigSpotNtl);
/// The signed counterpart.
macro_rules! signed_qty {
    ($private:ident, $public:ident) => {
        #[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
        pub struct $private(i64);

        #[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
        pub struct $public(pub $private);
    };
}
signed_qty!(NtliPriv, Ntli);
signed_qty!(SziPriv, Szi);
#[derive(Ser, PartialEq)]
pub struct UserDelegation { pub a: u64, pub b: u64, pub c: u64 }
#[derive(Ser, PartialEq)]
pub struct EpochDelegation {
    #[serde(rename = "c")] pub current: Wei,
    #[serde(rename = "m")] pub lazy_min: Wei,
    #[serde(rename = "e")] pub lazy_epoch_round: NRounds,
}
#[derive(Ser, PartialEq)]
pub struct ValidatorState { pub total_delegated: Wei, pub delegator_to_epoch_delegation: L1Map<User, EpochDelegation> }
#[derive(Ser, PartialEq)]
pub struct Delegations { pub user_to_delegations: L1Map<User, L1Map<User, UserDelegation>>, pub validator_to_state: L1Map<User, ValidatorState> }

#[cfg(timebook)]
pub use book::Time;
#[cfg(not(timebook))]
include!("stamp.rs");
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidator(pub Address);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CSigner(pub Address);
#[derive(Ser, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Round(pub u64);
#[derive(Ser, Clone, Copy, PartialEq)] pub struct VoteWeight(pub u64);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct BridgeEpoch(pub u64);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Unvalidated<T>(pub T);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum NodeIp { Ip(std::net::Ipv4Addr) }
pub mod staking {
    use super::*;
    #[derive(Ser, PartialEq)] pub struct ValidatorState { pub delegations: L1Map<User, Wei>, pub hot_user: User, pub cold_user: User }
    #[derive(Ser, PartialEq)] pub struct EpochState { pub validator_states: L1Map<Validator, ValidatorState>, pub start_time: Time }
    #[derive(Ser, PartialEq)] pub struct Staking {
        pub epoch_states: L1Map<BridgeEpoch, EpochState>, pub active_epoch: BridgeEpoch, pub cur_epoch_state: EpochState, pub cur_epoch: BridgeEpoch,
         pub epoch_duration_seconds: std::num::NonZeroU64, #[serde(skip_serializing_if = "is_default")] pub allowed_validators: std::collections::BTreeSet<Validator>,
    }
}
/// A profile without a commission is read as the whole reward, 10,000 basis points.
fn whole_bps() -> u64 { 10_000 }
#[derive(Ser, PartialEq)] pub struct CValidatorProfile { pub node_ip: NodeIp, pub name: String, pub description: String, #[serde(skip_serializing_if = "is_default")] pub delegations_disabled: bool,  pub commission_bps: u64, pub signer: CSigner }
#[derive(Ser, PartialEq)]  pub enum CValidatorAction {
    Register { profile: CValidatorProfile, #[serde(skip_serializing_if = "is_default")] unjailed: bool, initial_wei: Unvalidated<u64> },
    #[serde(rename_all = "snake_case")]
    ChangeProfile {
        node_ip: Option<NodeIp>, name: Option<String>, description: Option<String>, #[serde(skip_serializing_if = "is_default")] unjailed: bool,
        disable_delegations: Option<bool>, commission_bps: Option<Unvalidated<u64>>, signer: Option<H160>,
    },
    Unregister,
}
#[derive(Ser, PartialEq)] pub struct Stake { #[serde(rename = "e", skip_serializing_if = "is_default")] pub effective: Wei, #[serde(rename = "t", skip_serializing_if = "is_default")] pub target: Wei }
#[derive(Ser, PartialEq)] pub struct CValidatorStakes { pub max_n_validators: Option<usize>, pub validator_to_stake: L1Map<CValidator, Stake>, #[serde(skip_serializing_if = "is_default")] pub hv: std::collections::BTreeSet<CValidator> }
#[derive(Ser, PartialEq)] pub struct CValidatorState { pub register_time: Time, pub last_signer_change_time: Time, pub delegations_blocked: bool }
#[derive(Ser, PartialEq)] pub struct RetiredSigner { pub validator: CValidator, pub last_epoch_round: Round }
#[derive(Ser, PartialEq)] pub struct EpochValues<V> { pub initial_round: Round, pub round_to_val: L1Map<Round, V> }
/// Rounds between two epoch changes; never zero.
#[derive(Ser, Clone, Copy, PartialEq)] pub struct EpochPeriod(pub std::num::NonZeroU64);
#[derive(Ser, PartialEq)] pub struct EpochTracker<V> { pub epoch_values: EpochValues<V>, pub current: V, pub period: EpochPeriod, pub n_keep: usize, pub current_round: Round }
#[derive(Ser, PartialEq)] pub struct Withdrawal { pub user: User, pub wei: Wei }
#[derive(Ser, PartialEq)] pub struct TotalWithdrawal { pub wei: Wei, pub n: usize }
#[derive(Ser, PartialEq)] pub struct PendingWithdrawals { pub queue: L1Map<Time, Vec<Withdrawal>>, pub user_to_total_withdrawal: L1Map<User, TotalWithdrawal> }
#[derive(Ser, PartialEq)] #[serde(rename_all = "snake_case")] pub enum VoteChoice { Yes, No, Abstain }
#[derive(Ser, PartialEq)] #[serde(rename_all = "snake_case")] pub enum ProposalCategory { Constitutional, Electoral, Ecosystem, Accelerated }
#[derive(Ser, PartialEq)] pub struct Vote { pub choice: VoteChoice, pub weight: VoteWeight }
#[derive(Ser, PartialEq)] pub struct Proposal {
    pub title: String, pub description: String, pub end: Time, pub votes: L1Map<User, Vote>, pub proposer: User, pub quorum: VoteWeight, pub category: ProposalCategory,
}
#[derive(Ser, PartialEq)] pub struct BucketGuard(BucketGuardInner);
#[derive(Ser, PartialEq)] pub struct BucketGuardInner { last_bucket: u64, bucket_millis: std::num::NonZeroU64 }

/// Votes on one key: who voted for which value, and whether a quorum settled it.
#[derive(Ser, PartialEq)] pub enum QuorumStatus<V> { Q(V), N }
#[derive(Ser, PartialEq)] pub struct ValueState<A, B, S> { pub vks: L1Map<A, S>, pub hvs: L1Map<B, S> }
#[derive(Ser, PartialEq)]
pub struct UniqueKeyState<V, A, B, S> { pub qst: QuorumStatus<V>, pub vts: L1Map<V, ValueState<A, B, S>> }
#[derive(Ser, PartialEq)]
pub struct VoteTrackerInner<P, K, V, A, B, S> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V, A, B, S>> }
#[derive(Ser, PartialEq)]
pub struct VoteTracker<P, K, V, A, B, S>(VoteTrackerInner<P, K, V, A, B, S>);
impl<P, K, V, A, B, S> VoteTracker<P, K, V, A, B, S> {
    pub fn new(name: &str, hsc: P) -> Self { let i = L1Map::default(); Self(VoteTrackerInner { name: name.to_string(), hsc, i }) }
}
/// A voter type with no values: the tracker leaves that side empty.
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum NoVoter {}
#[derive(Ser, PartialEq)] pub struct NoopHardQuorumPolicy;
#[derive(Ser, PartialEq)] pub struct ColdHardQuorumPolicy;
#[derive(Ser, PartialEq)] pub struct HardQuorum { pub q: f64, pub i: f64 }
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Nonce(pub u64);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct UserNonce { pub u: H160, pub n: Nonce }
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct UserUsd { pub user: H160, pub usd: u64 }
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct L1Hash(pub Hash32);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Validator(pub Hash32);

/// Seconds as a float: zero or a positive finite value.
#[derive(Ser, Clone, Copy, Default, PartialEq)]
pub struct Duration(f64);
impl Duration { pub fn new(v: f64) -> Option<Self> { if v.is_finite() && v >= 0.0 { Some(Self(v)) } else { None } } }

#[derive(Ser, PartialEq)]
pub struct SignatureTracker<H>(VoteTrackerInner<HardQuorum, u64, H, CValidator, Validator, Signature>);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct AbciDigest(pub Hash32);
#[derive(Ser, PartialEq)] pub struct HashHardQuorum<H> { pub h: H, pub a: L1Map<H160, Signature>, pub b: L1Map<CValidator, Signature> }
#[derive(Ser, PartialEq)] pub struct HardforkHashTracker<H> { pub q: bool, pub l: Option<H> }
impl<H> Default for HardforkHashTracker<H> { fn default() -> Self { Self { q: false, l: None } } }
#[derive(Ser, PartialEq)] pub struct HeightTime { pub t: Time }
#[derive(Ser, PartialEq)]  pub struct HashSignatureTracker<H: PartialEq> {
    pub tracker: SignatureTracker<H>, pub qrs: Vec<(u64, HashHardQuorum<H>)>, pub highest_quorum_height: u64,
    #[serde(skip_serializing_if = "is_default")] pub htm: L1Map<u64, HeightTime>, pub adu: Duration, #[serde(skip_serializing_if = "is_default")] pub h: HardforkHashTracker<H>,
}

#[derive(Ser, PartialEq)] pub struct Standing { pub vas: L1Map<CValidator, Wei>, pub qsf: f64 }

/// Stake a user holds outside any delegation, and how long it stays locked.
#[derive(Ser, PartialEq)] pub struct StakingUserState { pub b: Wei, pub l: Time }
type AddressVotes = VoteTracker<NoopHardQuorumPolicy, H160, (), H160, NoVoter, Time>;
/// Parts of the staking state that older snapshots lack.
pub mod missing {
    use super::*;
    #[inline(never)] pub fn jail_votes() -> AddressVotes { VoteTracker::new("jail vote tracker", NoopHardQuorumPolicy) }
        pub fn unix_epoch() -> Time { Time::default() }
    pub fn one_hour() -> std::num::NonZeroU64 { std::num::NonZeroU64::new(3_600).unwrap() }
    pub fn one_day() -> Duration { Duration(86_400.0) }
    pub fn ten_seconds() -> Duration { Duration(10.0) }
    pub fn ten_days() -> Duration { Duration(864_000.0) }
}
/// The chain's validator staking state.
#[derive(Ser, PartialEq)] pub struct CStaking {
    pub stakes: EpochTracker<CValidatorStakes>, pub allowed_validators: std::collections::BTreeSet<CValidator>, pub allow_all_validators: bool,
    pub broadcasters: std::collections::BTreeSet<User>, pub validator_to_profile: L1Map<CValidator, CValidatorProfile>, pub delegations: Delegations,
    pub proposals: L1Map<User, Proposal>, pub stakes_decay_bucket_guard: BucketGuard, pub jailed_signers: EpochTracker<std::collections::BTreeSet<CSigner>>,
     pub jvt: AddressVotes, pub jail_until: L1Map<CSigner, Time>, pub signer_to_last_manual_unjail_time: L1Map<CSigner, Time>,
    #[serde(skip_serializing_if = "is_default")] pub retired_signers: L1Map<CSigner, RetiredSigner>, #[serde(skip_serializing_if = "is_default")] pub native_token_reserve: Option<Wei>,
    pub stage_reward_bucket_guard: BucketGuard, pub validator_to_staged_rewards: L1Map<CValidator, Wei>, pub distribute_reward_bucket_guard: BucketGuard,
    pub user_states: L1Map<User, StakingUserState>, pub pending_withdrawals: PendingWithdrawals, pub self_delegation_requirement: Wei,
    #[serde(skip_serializing_if = "is_default")] pub disabled_validators: std::collections::BTreeSet<CValidator>, #[serde(skip_serializing_if = "is_default")] pub disabled_node_ips: std::collections::BTreeSet<NodeIp>,
    #[serde(skip_serializing_if = "is_default")] pub validator_to_state: L1Map<CValidator, CValidatorState>,  pub lsc: Time,
     pub gms: Duration,  pub vms: Duration,
}

#[allow(non_snake_case)] pub mod spot;
#[allow(non_snake_case)] pub mod full;
pub mod small;
pub mod bridge;
pub mod agents;
pub mod votes;
pub mod records;
#[allow(non_snake_case)] pub mod exch;
#[allow(non_snake_case)] pub mod book;
#[allow(non_snake_case)] pub mod trackers;
#[allow(non_snake_case)] pub mod oracle_hip3;
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)] pub struct Token(pub u64);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct TwapId(pub u64);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct Oid(pub u64);
/// The same reader for quantities that are never zero.
macro_rules! nonzero_qty {
    ($private:ident, $public:ident) => {
        #[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $private(std::num::NonZeroU64);

        #[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $public(pub $private);
    };
}
nonzero_qty!(PxPriv, Px);
nonzero_qty!(UsdcPxPriv, UsdcPx);
/// Spot sizes and prices, distinct from the perpetual ones of the same names.
pub mod spot_qty { use super::*; unsigned_qty!(SzPriv, Sz); nonzero_qty!(PxPriv, Px); }


mod positions;
#[cfg(volmod)]
mod volumes { use super::*; use exch::{Date, ScaledVlm}; include!("volumes.rs"); }
mod usdc_scale;
mod roots;

fn main() {
    roots::run();
}
