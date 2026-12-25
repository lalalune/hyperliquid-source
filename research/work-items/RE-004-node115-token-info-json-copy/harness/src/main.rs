#![allow(dead_code)]
#![recursion_limit = "512"]
//! Pretty JSON writer of the spot token record. The types are those of RE-002-node115-trading-state-encoders (`body.rs` there, whose other modules are used from
//! their place); the record `Shared` below decides which field types occur once and which more often.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Items of the crate root, shared by the library (lib.rs) and the binary (one.rs).
use serde::{Serialize, Serializer};
use serde::Serialize as Ser;
use std::fmt;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl std::hash::Hash for H160 { fn hash<H: std::hash::Hasher>(&self, h: &mut H) { h.write(&self.0) } }
/// A 16-byte identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H128(pub [u8; 16]);
impl std::hash::Hash for H128 { fn hash<H: std::hash::Hasher>(&self, h: &mut H) { h.write(&self.0) } }


macro_rules! fixed { ($($name:ident $size:literal),*) => { $(
    impl Serialize for $name {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { let mut text = [0; 2 + 2 * $size]; hex::serialize_raw(&mut text, &self.0, s) }
    } )* }; }
fixed!(H128 16, H160 20, Hash32 32);
/// 256-bit integer, written as minimal hexadecimal like `impl-serde`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);
impl Serialize for U256 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; 2 + 2 * 32];
        let mut bytes = [0; 32];
        for limb in 0..4 { bytes[8 * limb..8 * limb + 8].copy_from_slice(&self.0[3 - limb].to_be_bytes()); }
        hex::serialize_uint(&mut text, &bytes, s)
    }
}
/// A 20-byte account address.
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub H160);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash32(pub [u8; 32]);



#[derive(Ser, Clone, Copy, PartialEq)] pub struct Signature { pub r: U256, pub s: U256, pub v: u8 }

pub use l1_map::L1Map;
#[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/l1_map.rs"] pub mod l1_map;
#[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/defaults.rs"] pub mod defaults;
#[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/hex.rs"] pub mod hex;
#[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/time.rs"] pub mod time;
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

use time::DateTime;
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename = "Time")]
pub struct InnerTime(DateTime);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Time(InnerTime);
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
#[derive(Ser, PartialEq)] pub struct ValueState<A: Ord, B: Ord, S> { pub vks: L1Map<A, S>, pub hvs: L1Map<B, S> }
#[derive(Ser, PartialEq)] 
pub struct UniqueKeyState<V: Ord, A: Ord, B: Ord, S> { pub qst: QuorumStatus<V>, pub vts: L1Map<V, ValueState<A, B, S>> }
#[derive(Ser, PartialEq)] 
pub struct VoteTrackerInner<P, K: Ord, V: Ord, A: Ord, B: Ord, S> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V, A, B, S>> }
#[derive(Ser, PartialEq)] 
pub struct VoteTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S>(VoteTrackerInner<P, K, V, A, B, S>);
impl<P, K: Ord, V: Ord, A: Ord, B: Ord, S> VoteTracker<P, K, V, A, B, S> {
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
pub struct SignatureTracker<H: Ord>(VoteTrackerInner<HardQuorum, u64, H, CValidator, Validator, Signature>);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct AbciDigest(pub Hash32);
#[derive(Ser, PartialEq)] pub struct HashHardQuorum<H> { pub h: H, pub a: L1Map<H160, Signature>, pub b: L1Map<CValidator, Signature> }
#[derive(Ser, PartialEq)] pub struct HardforkHashTracker<H> { pub q: bool, pub l: Option<H> }
impl<H> Default for HardforkHashTracker<H> { fn default() -> Self { Self { q: false, l: None } } }
#[derive(Ser, PartialEq)] pub struct HeightTime { pub t: Time }
#[derive(Ser, PartialEq)]  pub struct HashSignatureTracker<H: Ord> {
    pub tracker: SignatureTracker<H>, pub qrs: Vec<(u64, HashHardQuorum<H>)>, pub highest_quorum_height: u64,
    #[serde(skip_serializing_if = "is_default")] pub htm: L1Map<u64, HeightTime>, pub adu: Duration, #[serde(skip_serializing_if = "is_default")] pub h: HardforkHashTracker<H>,
}

#[derive(Ser, PartialEq)] pub struct Standing { pub vas: L1Map<CValidator, Wei>, pub qsf: f64 }
#[derive(Ser, PartialEq)] pub struct EpochVote { pub eti: Time, pub vtr: VoteTracker<HardQuorum, (), (), CValidator, CValidator, ()>, pub qre: bool, pub sta: Standing }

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
    pub retired_signers: L1Map<CSigner, RetiredSigner>, pub native_token_reserve: Option<Wei>,
    pub stage_reward_bucket_guard: BucketGuard, pub validator_to_staged_rewards: L1Map<CValidator, Wei>, pub distribute_reward_bucket_guard: BucketGuard,
    pub user_states: L1Map<User, StakingUserState>, pub pending_withdrawals: PendingWithdrawals, pub self_delegation_requirement: Wei,
    pub disabled_validators: std::collections::BTreeSet<CValidator>, pub disabled_node_ips: std::collections::BTreeSet<NodeIp>,
    pub validator_to_state: L1Map<CValidator, CValidatorState>,  pub lsc: Time,
     pub gms: Duration,  pub vms: Duration,
}

/// Records that own one tracker of each kind; the field names are ours.
#[derive(Ser, PartialEq)] pub struct TrackersA {
    pub one: VoteTracker<NoopHardQuorumPolicy, H160, (), H160, NoVoter, Time>, pub two: VoteTracker<NoopHardQuorumPolicy, H160, (), H160, NoVoter, Time>,
    pub three: Option<VoteTracker<NoopHardQuorumPolicy, H160, (), H160, NoVoter, Time>>,
}
#[derive(Ser, PartialEq)] pub struct TrackersB {
    pub two: VoteTracker<HardQuorum, Hash32, UserUsd, Validator, CValidator, ()>,
}

#[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/small.rs"] pub mod small;
#[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/bridge.rs"] pub mod bridge;
#[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/agents.rs"] pub mod agents;
#[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/votes.rs"] pub mod votes;
#[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/records.rs"] pub mod records;
#[allow(non_snake_case)] #[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/exch.rs"] pub mod exch;
#[allow(non_snake_case)] #[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/book.rs"] pub mod book;
#[allow(non_snake_case)] #[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/trackers.rs"] pub mod trackers;
#[allow(non_snake_case)] #[path = "../../../RE-002-node115-trading-state-encoders/harness/l/src/oracle_hip3.rs"] pub mod oracle_hip3;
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


use serde::ser::SerializeStruct;
use std::collections::BTreeSet;
/// The set of frozen users; only its size and that it is written as the set or as null are known.
#[repr(u32)]
pub enum Freeze { Never, Allowed(BTreeSet<User>), Revoked }
impl Serialize for Freeze {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { match self { Self::Allowed(users) => s.serialize_some(users), _ => s.serialize_none() } }
}
/// Spot token record; declared in the order of the offsets.
#[repr(C)]
pub struct TokenInfo {
    pub seeded_usdc: Option<Wei>, pub frozen_users: Freeze, pub spec: records::TokenSpec, pub spots: Vec<exch::Spot>, pub full_name: Option<String>,
    pub annotation: Option<exch::Annotation>, pub deploy_gas_wei: Wei, pub deploy_gas_token: Token, pub non_circulating_users: BTreeSet<User>,
    pub deployer_trading_fee_share: records::Decibps, pub deploy_time: Time, pub evm_contract: Option<small::EvmContract>, pub deployer: Option<User>,
}
const _: () = assert!(size_of::<TokenInfo>() == 0x158 && std::mem::offset_of!(TokenInfo, deployer) == 0x142);
/// Written out like the derived implementation, because the keys come in another order than the fields.
impl Serialize for TokenInfo {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut z = s.serialize_struct("TokenInfo", 12 + self.annotation.is_some() as usize)?;
        z.serialize_field("deployer", &self.deployer)?;
        z.serialize_field("spec", &self.spec)?;
        z.serialize_field("spots", &self.spots)?;
        z.serialize_field("deploy_time", &self.deploy_time)?;
        z.serialize_field("deploy_gas_wei", &self.deploy_gas_wei)?;
        z.serialize_field("deploy_gas_token", &self.deploy_gas_token)?;
        z.serialize_field("evm_contract", &self.evm_contract)?;
        z.serialize_field("full_name", &self.full_name)?;
        z.serialize_field("seeded_usdc", &self.seeded_usdc)?;
        z.serialize_field("non_circulating_users", &self.non_circulating_users)?;
        z.serialize_field("deployer_trading_fee_share", &self.deployer_trading_fee_share)?;
        z.serialize_field("frozen_users", &self.frozen_users)?;
        if self.annotation.is_some() { z.serialize_field("annotation", &self.annotation)?; } else { z.skip_field("annotation")?; }
        z.end()
    }
}
/// Second uses of field types. A type that only one record writes keeps its own `serialize_field`; the others are written in place.
#[derive(Ser)] pub struct Shared {
    #[cfg(not(u0))] pub deployer: Option<User>, #[cfg(not(u1))] pub token: Token, #[cfg(not(u2))] pub value: Wei,
    #[cfg(not(u3))] pub name: Option<String>, #[cfg(not(u4))] pub cash: Option<Wei>, #[cfg(not(u5))] pub users: BTreeSet<User>, #[cfg(not(u9))] pub spots: Vec<exch::Spot>,
    #[cfg(u6)] pub time: Time, #[cfg(u7)] pub text: String, #[cfg(u8)] pub flag: bool,
}
pub fn all<T: Serialize>() {
    use std::hint::black_box;
    black_box((|x: &T| serde_json::to_vec_pretty(x)) as fn(&T) -> serde_json::Result<Vec<u8>>);
}
fn main() {
    all::<Vec<TokenInfo>>();
    #[cfg(not(v0))] all::<(TokenInfo, TokenInfo)>();
    all::<(Shared, Shared)>();
    #[cfg(v1)] all::<Shared>();
    #[cfg(not(v2))] all::<records::TokenSpec>();
    #[cfg(v3)] all::<(records::TokenSpec, Time)>();
    #[cfg(v4)] all::<Time>();
    #[cfg(v5)] { all::<Vec<User>>(); all::<Vec<Wei>>(); all::<Vec<Token>>(); }
    #[cfg(v6)] all::<CStaking>();
    #[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
    fill::run(std::hint::black_box(3));
}
#[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
mod fill;
