#![deny(unsafe_code)]
#![allow(dead_code, unused_imports, unused_macros)]
#![recursion_limit = "512"]
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize as De;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::marker::PhantomData;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl std::hash::Hash for H160 { fn hash<H: std::hash::Hasher>(&self, h: &mut H) { h.write(&self.0) } }
/// A 16-byte identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H128(pub [u8; 16]);
impl std::hash::Hash for H128 { fn hash<H: std::hash::Hasher>(&self, h: &mut H) { h.write(&self.0) } }
impl<'de> Deserialize<'de> for H128 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 16];
        d.deserialize_str(HexBytes { len: ExpectedLen::Exact(&mut bytes) })?;
        Ok(H128(bytes))
    }
}
/// Accepted byte lengths of a hex string or byte sequence, with the output buffer.
enum ExpectedLen<'a> { Exact(&'a mut [u8]), #[allow(dead_code)] Between(usize, &'a mut [u8]) }
impl fmt::Display for ExpectedLen<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(b) => write!(f, "length of {}", b.len() * 2),
            Self::Between(min, b) => write!(f, "length between ({}; {}]", min * 2, b.len() * 2),
        }
    }
}
struct HexBytes<'a> { len: ExpectedLen<'a> }
impl<'de> Visitor<'de> for HexBytes<'_> {
    type Value = usize;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a (both 0x-prefixed or not) hex string or byte array containing {} bytes", self.len)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<usize, E> {
        let v = v.strip_prefix("0x").unwrap_or(v).as_bytes();
        let ok = match &self.len {
            ExpectedLen::Exact(b) => v.len() == 2 * b.len(),
            ExpectedLen::Between(min, b) => v.len() <= 2 * b.len() && v.len() > 2 * min,
        };
        if !ok { return Err(E::invalid_length(v.len(), &self)); }
        let out = match self.len { ExpectedLen::Exact(b) | ExpectedLen::Between(_, b) => b };
        for (i, pair) in v.chunks(2).enumerate() {
            let mut x = 0;
            for c in pair {
                x = x << 4 | match c { b'0'..=b'9' => c - b'0', b'a'..=b'f' => c - b'a' + 10, b'A'..=b'F' => c - b'A' + 10, _ => return Err(E::custom("invalid hex")) };
            }
            out[i] = x;
        }
        Ok(v.len() / 2)
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<usize, E> {
        let ok = match &self.len {
            ExpectedLen::Exact(b) => v.len() == b.len(),
            ExpectedLen::Between(min, b) => v.len() <= b.len() && v.len() > *min,
        };
        if !ok { return Err(E::invalid_length(v.len(), &self)); }
        match self.len { ExpectedLen::Exact(b) | ExpectedLen::Between(_, b) => b[..v.len()].copy_from_slice(v) }
        Ok(v.len())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<usize, A::Error> {
        let mut v = Vec::new();
        while let Some(b) = s.next_element::<u8>()? { v.push(b); }
        self.visit_bytes(&v)
    }
}
impl<'de> Deserialize<'de> for H160 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 20];
        d.deserialize_str(HexBytes { len: ExpectedLen::Exact(&mut bytes) })?;
        Ok(H160(bytes))
    }
}
/// A 20-byte account address.
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub H160);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash32(pub [u8; 32]);
impl<'de> Deserialize<'de> for Hash32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 32];
        d.deserialize_str(HexBytes { len: ExpectedLen::Exact(&mut bytes) })?;
        Ok(Hash32(bytes))
    }
}

/// Text between the primitive name and the type name in the expected-type message; empty for every type seen.
pub const NO_SUFFIX: &str = "";
/// 256-bit integer read like `impl-serde`: up to 32 big-endian bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256(pub alt_u256::U256);
fn deserialize_check_len<'a, 'de, D: Deserializer<'de>>(d: D, len: ExpectedLen<'a>) -> Result<usize, D::Error> { d.deserialize_str(HexBytes { len }) }
impl<'de> Deserialize<'de> for U256 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 32];
        let wrote = deserialize_check_len(d, ExpectedLen::Between(0, &mut bytes))?;
        Ok(U256(bytes[0..wrote].into()))
    }
}
#[derive(De, Clone, Copy)] pub struct Signature { pub r: U256, pub s: U256, pub v: u8 }

/// `base/src/l1_map`: sorted ring up to 64 rows, tree above that.
enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct L1Map<K, V> { store: Store<K, V> }

impl<K, V> Default for L1Map<K, V> { fn default() -> Self { Self { store: Store::Small(VecDeque::new()) } } }
impl<K: Ord, V> L1Map<K, V> {
    /// Rows of 272 bytes and more keep a ring only when empty.
    const RING_ROWS: usize = if std::mem::size_of::<(K, V)>() >= 272 { 0 } else { 64 };

    /// Sort rows by key and reject duplicates.
    pub fn from_unique_rows(mut rows: Vec<(K, V)>) -> Option<Self> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
        }
        Some(Self::from_sorted_rows(rows))
    }

    fn from_sorted_rows(rows: Vec<(K, V)>) -> Self {
        if rows.len() > Self::RING_ROWS {
            Self { store: Store::Large(rows.into_iter().collect()) }
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self { store: Store::Small(ring) }
        }
    }
}

/// serde's preallocation bound: at most 1 MiB of rows.
fn cautious<T>(hint: Option<usize>) -> usize {
    std::cmp::min(hint.unwrap_or(0), (1024 * 1024) / std::mem::size_of::<T>())
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for L1Map<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Rows<K, V>(PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Rows<K, V> {
            type Value = L1Map<K, V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a map") }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_element::<(K, V)>()? { rows.push(row); }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_entry::<K, V>()? { rows.push(row); }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
        }
        if d.is_human_readable() { d.deserialize_any(Rows(PhantomData)) } else { d.deserialize_seq(Rows(PhantomData)) }
    }
}

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct User(pub Address);
#[derive(De, Clone, Copy)]
pub struct NRounds(pub u64);
macro_rules! unsigned_qty {
    ($private:ident, $public:ident) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
        pub struct $private(u64);
        impl<'de> Deserialize<'de> for $private {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $private;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(&format!("{}{} for {}", "u64", NO_SUFFIX, stringify!($private)))
                    }
                    fn visit_u64<E: de::Error>(self, v: u64) -> Result<$private, E> { Ok($private(v)) }
                    fn visit_i64<E: de::Error>(self, v: i64) -> Result<$private, E> {
                        u64::try_from(v).map($private).map_err(|_| E::custom(format!("invalid value {} for {} when visiting i64", v, stringify!($private))))
                    }
                    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<$private, A::Error> {
                        let v = a.next_element::<u64>()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
                        let _ = a.next_element::<de::IgnoredAny>()?;
                        Ok($private(v))
                    }
                }
                d.deserialize_any(V)
            }
        }
        #[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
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
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
        pub struct $private(i64);
        impl<'de> Deserialize<'de> for $private {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $private;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(&format!("{}{} for {}", "i64", NO_SUFFIX, stringify!($private)))
                    }
                    fn visit_i64<E: de::Error>(self, v: i64) -> Result<$private, E> { Ok($private(v)) }
                    fn visit_u64<E: de::Error>(self, v: u64) -> Result<$private, E> {
                        i64::try_from(v).map($private).map_err(|_| E::custom(format!("invalid value {} for {} when visiting u64", v, stringify!($private))))
                    }
                    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<$private, A::Error> {
                        let v = a.next_element::<i64>()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
                        let _ = a.next_element::<de::IgnoredAny>()?;
                        Ok($private(v))
                    }
                }
                d.deserialize_any(V)
            }
        }
        #[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
        pub struct $public(pub $private);
    };
}
signed_qty!(NtliPriv, Ntli);
signed_qty!(SziPriv, Szi);
#[derive(De)]
pub struct UserDelegation { pub a: u64, pub b: u64, pub c: u64 }
#[derive(De)]
pub struct EpochDelegation {
    #[serde(rename = "c", alias = "current")] pub current: Wei,
    #[serde(rename = "m", alias = "lazy_min")] pub lazy_min: Wei,
    #[serde(rename = "e", alias = "lazy_epoch_round")] pub lazy_epoch_round: NRounds,
}
#[derive(De)]
pub struct ValidatorState { pub total_delegated: Wei, pub delegator_to_epoch_delegation: L1Map<User, EpochDelegation> }
#[derive(De)]
pub struct Delegations { pub user_to_delegations: L1Map<User, L1Map<User, UserDelegation>>, pub validator_to_state: L1Map<User, ValidatorState> }

pub use chrono::NaiveDateTime as DateTime;
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename = "Time")]
pub struct InnerTime(DateTime);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Time(InnerTime);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidator(pub Address);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CSigner(pub Address);
#[derive(De, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Round(pub u64);
#[derive(De, Clone, Copy)] pub struct VoteWeight(pub u64);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct BridgeEpoch(pub u64);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Unvalidated<T>(pub T);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum NodeIp { Ip(std::net::Ipv4Addr) }
pub mod staking {
    use super::*;
    #[derive(De)] pub struct ValidatorState { pub delegations: L1Map<User, Wei>, pub hot_user: User, pub cold_user: User }
    #[derive(De)] pub struct EpochState { pub validator_states: L1Map<Validator, ValidatorState>, pub start_time: Time }
    #[derive(De)] pub struct Staking {
        pub epoch_states: L1Map<BridgeEpoch, EpochState>, pub active_epoch: BridgeEpoch, pub cur_epoch_state: EpochState, pub cur_epoch: BridgeEpoch,
        #[serde(default = "missing::one_hour")] pub epoch_duration_seconds: std::num::NonZeroU64, #[serde(default)] pub allowed_validators: std::collections::BTreeSet<Validator>,
    }
}
/// A profile without a commission is read as the whole reward, 10,000 basis points.
fn whole_bps() -> u64 { 10_000 }
#[derive(De)] pub struct CValidatorProfile { pub node_ip: NodeIp, pub name: String, pub description: String, #[serde(default)] pub delegations_disabled: bool, #[serde(default = "whole_bps")] pub commission_bps: u64, pub signer: CSigner }
#[derive(De)] #[serde(deny_unknown_fields)] pub enum CValidatorAction {
    Register { profile: CValidatorProfile, #[serde(default)] unjailed: bool, initial_wei: Unvalidated<u64> },
    #[serde(rename_all = "snake_case")]
    ChangeProfile {
        node_ip: Option<NodeIp>, name: Option<String>, description: Option<String>, #[serde(default)] unjailed: bool,
        disable_delegations: Option<bool>, commission_bps: Option<Unvalidated<u64>>, signer: Option<H160>,
    },
    Unregister,
}
#[derive(De)] pub struct Stake { #[serde(rename = "e", alias = "effective", default)] pub effective: Wei, #[serde(rename = "t", alias = "target", default)] pub target: Wei }
#[derive(De)] pub struct CValidatorStakes { pub max_n_validators: Option<usize>, pub validator_to_stake: L1Map<CValidator, Stake>, #[serde(default)] pub hv: std::collections::BTreeSet<CValidator> }
#[derive(De)] pub struct CValidatorState { pub register_time: Time, pub last_signer_change_time: Time, pub delegations_blocked: bool }
#[derive(De)] pub struct RetiredSigner { pub validator: CValidator, pub last_epoch_round: Round }
#[derive(De)] pub struct EpochValues<V> { pub initial_round: Round, pub round_to_val: L1Map<Round, V> }
/// Rounds between two epoch changes; never zero.
#[derive(De, Clone, Copy)] pub struct EpochPeriod(pub std::num::NonZeroU64);
#[derive(De)] pub struct EpochTracker<V> { pub epoch_values: EpochValues<V>, pub current: V, pub period: EpochPeriod, pub n_keep: usize, pub current_round: Round }
#[derive(De)] pub struct Withdrawal { pub user: User, pub wei: Wei }
#[derive(De)] pub struct TotalWithdrawal { pub wei: Wei, pub n: usize }
#[derive(De)] pub struct PendingWithdrawals { pub queue: L1Map<Time, Vec<Withdrawal>>, pub user_to_total_withdrawal: L1Map<User, TotalWithdrawal> }
#[derive(De)] #[serde(rename_all = "snake_case")] pub enum VoteChoice { Yes, No, Abstain }
#[derive(De)] #[serde(rename_all = "snake_case")] pub enum ProposalCategory { Constitutional, Electoral, Ecosystem, Accelerated }
#[derive(De)] pub struct Vote { pub choice: VoteChoice, pub weight: VoteWeight }
#[derive(De)] pub struct Proposal {
    pub title: String, pub description: String, pub end: Time, pub votes: L1Map<User, Vote>, pub proposer: User, pub quorum: VoteWeight, pub category: ProposalCategory,
}
#[derive(De)] pub struct BucketGuard(BucketGuardInner);
#[derive(De)] pub struct BucketGuardInner { last_bucket: u64, bucket_millis: std::num::NonZeroU64 }

/// Votes on one key: who voted for which value, and whether a quorum settled it.
#[derive(De)] pub enum QuorumStatus<V> { Q(V), N }
#[derive(De)] pub struct ValueState<A: Ord, B: Ord, S> { pub vks: L1Map<A, S>, pub hvs: L1Map<B, S> }
#[derive(De)] #[serde(bound(deserialize = "V: Deserialize<'de> + Ord, A: Deserialize<'de> + Ord, B: Deserialize<'de> + Ord, S: Deserialize<'de>"))]
pub struct UniqueKeyState<V: Ord, A: Ord, B: Ord, S> { pub qst: QuorumStatus<V>, pub vts: L1Map<V, ValueState<A, B, S>> }
#[derive(De)] #[serde(bound(deserialize = "P: Deserialize<'de>, K: Deserialize<'de> + Ord, V: Deserialize<'de> + Ord, A: Deserialize<'de> + Ord, B: Deserialize<'de> + Ord, S: Deserialize<'de>"))]
pub struct VoteTrackerInner<P, K: Ord, V: Ord, A: Ord, B: Ord, S> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V, A, B, S>> }
#[derive(De)] #[serde(bound(deserialize = "P: Deserialize<'de>, K: Deserialize<'de> + Ord, V: Deserialize<'de> + Ord, A: Deserialize<'de> + Ord, B: Deserialize<'de> + Ord, S: Deserialize<'de>"))]
pub struct VoteTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S>(VoteTrackerInner<P, K, V, A, B, S>);
impl<P, K: Ord, V: Ord, A: Ord, B: Ord, S> VoteTracker<P, K, V, A, B, S> {
    pub fn new(name: &str, hsc: P) -> Self { let i = L1Map::default(); Self(VoteTrackerInner { name: name.to_string(), hsc, i }) }
}
/// A voter type with no values: the tracker leaves that side empty.
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum NoVoter {}
#[derive(De)] pub struct NoopHardQuorumPolicy;
#[derive(De)] pub struct ColdHardQuorumPolicy;
#[derive(De)] pub struct HardQuorum { pub q: f64, pub i: f64 }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Nonce(pub u64);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct UserNonce { pub u: H160, pub n: Nonce }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct UserUsd { pub user: H160, pub usd: u64 }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct L1Hash(pub Hash32);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Validator(pub Hash32);

/// Seconds as a float: zero or a positive finite value.
#[derive(Clone, Copy, Default)]
pub struct Duration(f64);
impl Duration { pub fn new(v: f64) -> Option<Self> { if v.is_finite() && v >= 0.0 { Some(Self(v)) } else { None } } }
impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = f64::deserialize(d)?;
        Duration::new(v).ok_or_else(|| de::Error::custom("invalid Duration"))
    }
}
#[derive(De)] #[serde(bound(deserialize = "H: Deserialize<'de> + Ord"))]
pub struct SignatureTracker<H: Ord>(VoteTrackerInner<HardQuorum, u64, H, CValidator, Validator, Signature>);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct AbciDigest(pub Hash32);
#[derive(De)] pub struct HashHardQuorum<H> { pub h: H, pub a: L1Map<H160, Signature>, pub b: L1Map<CValidator, Signature> }
#[derive(De)] pub struct HardforkHashTracker<H> { pub q: bool, pub l: Option<H> }
impl<H> Default for HardforkHashTracker<H> { fn default() -> Self { Self { q: false, l: None } } }
#[derive(De)] pub struct HeightTime { pub t: Time }
#[derive(De)] #[serde(bound(deserialize = "H: Deserialize<'de> + Ord"))] pub struct HashSignatureTracker<H: Ord> {
    pub tracker: SignatureTracker<H>, pub qrs: Vec<(u64, HashHardQuorum<H>)>, pub highest_quorum_height: u64,
    #[serde(default)] pub htm: L1Map<u64, HeightTime>, pub adu: Duration, #[serde(default)] pub h: HardforkHashTracker<H>,
}

#[derive(De)] pub struct Standing { pub vas: L1Map<CValidator, Wei>, pub qsf: f64 }
#[derive(De)] pub struct EpochVote { pub eti: Time, pub vtr: VoteTracker<HardQuorum, (), (), CValidator, CValidator, ()>, pub qre: bool, pub sta: Standing }

/// Stake a user holds outside any delegation, and how long it stays locked.
#[derive(De)] pub struct StakingUserState { pub b: Wei, pub l: Time }
type AddressVotes = VoteTracker<NoopHardQuorumPolicy, H160, (), H160, NoVoter, Time>;
/// Parts of the staking state that older snapshots lack.
pub mod missing {
    use super::*;
    #[inline(never)] pub fn jail_votes() -> AddressVotes { VoteTracker::new("jail vote tracker", NoopHardQuorumPolicy) }
    /// 1970-01-01 in chrono's packed year, ordinal and flags.
    pub fn unix_epoch() -> Time { Time(InnerTime(DateTime::UNIX_EPOCH)) }
    pub fn one_hour() -> std::num::NonZeroU64 { std::num::NonZeroU64::new(3_600).unwrap() }
    pub fn one_day() -> Duration { Duration(86_400.0) }
    pub fn ten_seconds() -> Duration { Duration(10.0) }
    pub fn ten_days() -> Duration { Duration(864_000.0) }
}
/// The chain's validator staking state.
#[derive(De)] pub struct CStaking {
    pub stakes: EpochTracker<CValidatorStakes>, pub allowed_validators: std::collections::BTreeSet<CValidator>, pub allow_all_validators: bool,
    pub broadcasters: std::collections::BTreeSet<User>, pub validator_to_profile: L1Map<CValidator, CValidatorProfile>, pub delegations: Delegations,
    pub proposals: L1Map<User, Proposal>, pub stakes_decay_bucket_guard: BucketGuard, pub jailed_signers: EpochTracker<std::collections::BTreeSet<CSigner>>,
    #[serde(default = "missing::jail_votes")] pub jvt: AddressVotes, pub jail_until: L1Map<CSigner, Time>, pub signer_to_last_manual_unjail_time: L1Map<CSigner, Time>,
    #[serde(default)] pub retired_signers: L1Map<CSigner, RetiredSigner>, #[serde(default)] pub native_token_reserve: Option<Wei>,
    pub stage_reward_bucket_guard: BucketGuard, pub validator_to_staged_rewards: L1Map<CValidator, Wei>, pub distribute_reward_bucket_guard: BucketGuard,
    pub user_states: L1Map<User, StakingUserState>, pub pending_withdrawals: PendingWithdrawals, pub self_delegation_requirement: Wei,
    #[serde(default)] pub disabled_validators: std::collections::BTreeSet<CValidator>, #[serde(default)] pub disabled_node_ips: std::collections::BTreeSet<NodeIp>,
    #[serde(default)] pub validator_to_state: L1Map<CValidator, CValidatorState>, #[serde(default = "missing::unix_epoch")] pub lsc: Time,
    #[serde(default = "missing::one_day")] pub gms: Duration, #[serde(default = "missing::ten_days")] pub vms: Duration,
}

/// Records that own one tracker of each kind; the field names are ours.
#[derive(De)] pub struct TrackersA {
    pub one: VoteTracker<NoopHardQuorumPolicy, H160, (), H160, NoVoter, Time>, pub two: VoteTracker<NoopHardQuorumPolicy, H160, (), H160, NoVoter, Time>,
    pub three: Option<VoteTracker<NoopHardQuorumPolicy, H160, (), H160, NoVoter, Time>>,
}
#[derive(De)] pub struct TrackersB {
    pub two: VoteTracker<HardQuorum, Hash32, UserUsd, Validator, CValidator, ()>,
}

pub mod small;
pub mod bridge;
pub mod agents;
pub mod votes;
pub mod records;
#[allow(non_snake_case)] pub mod exch;
#[allow(non_snake_case)] pub mod book;
#[allow(non_snake_case)] pub mod trackers;
#[allow(non_snake_case)] pub mod oracle_hip3;
mod spot_evm;
#[allow(non_snake_case)] pub mod family;
#[allow(non_snake_case)] pub mod locus;
#[cfg(any(feature = "sizes", feature = "exchange"))] pub mod misc;
#[cfg(any(feature = "sizes", feature = "exchange"))] pub mod exchange;
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)] pub struct Token(pub u64);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct TwapId(pub u64);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct Oid(pub u64);
/// The same reader for quantities that are never zero.
macro_rules! nonzero_qty {
    ($private:ident, $public:ident) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $private(std::num::NonZeroU64);
        impl<'de> Deserialize<'de> for $private {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $private;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(&format!("{}{} for {}", "NonZeroU64", NO_SUFFIX, stringify!($private)))
                    }
                    fn visit_u64<E: de::Error>(self, v: u64) -> Result<$private, E> {
                        std::num::NonZeroU64::new(v).map($private).ok_or_else(|| E::custom(format!("invalid value {} for {} when visiting u64", v, stringify!($private))))
                    }
                    fn visit_i64<E: de::Error>(self, v: i64) -> Result<$private, E> {
                        let v = u64::try_from(v).map_err(|_| E::custom(format!("invalid value {} for {} converting to intermediate u64 when visiting i64", v, stringify!($private))))?;
                        std::num::NonZeroU64::new(v).map($private).ok_or_else(|| E::custom(format!("invalid value {} for {} when visiting i64", v, stringify!($private))))
                    }
                    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<$private, A::Error> {
                        let v = a.next_element::<std::num::NonZeroU64>()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
                        let _ = a.next_element::<de::IgnoredAny>()?;
                        Ok($private(v))
                    }
                }
                d.deserialize_any(V)
            }
        }
        #[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $public(pub $private);
    };
}
nonzero_qty!(PxPriv, Px);
nonzero_qty!(UsdcPxPriv, UsdcPx);
/// Spot sizes and prices, distinct from the perpetual ones of the same names.
pub mod spot_qty { use super::*; unsigned_qty!(SzPriv, Sz); nonzero_qty!(PxPriv, Px); }
fn use_it<'a, T: Deserialize<'a>>(b: &'a [u8]) {
    #[cfg(feature = "rmp")]
    { let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b)); }
    #[cfg(feature = "json")]
    { let _ = std::hint::black_box(serde_json::from_str::<T>(std::str::from_utf8(b).unwrap_or(""))); }
}
/// Hands a map on to another record's own map reader.
struct MapOf<T>(PhantomData<T>);
impl<'de, T: Deserialize<'de>> Visitor<'de> for MapOf<T> {
    type Value = T;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("a map") }
    fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<T, A::Error> { T::deserialize(de::value::MapAccessDeserializer::new(a)) }
}
fn from_map<'a, T: Deserialize<'a>>(b: &'a [u8]) { use_it::<T>(b) }
/// The same record behind an option, in a pair and in a list.
fn contexts<'a, T: Deserialize<'a>>(b: &'a [u8]) { use_it::<Option<T>>(b); use_it::<(T, T)>(b); use_it::<Vec<T>>(b); }
/// Iterate a map by value, as the state transitions do.
#[inline(never)]
fn walk<K, V>(m: std::collections::BTreeMap<K, V>) {
    {
        for row in m { std::hint::black_box(row); }
    }
}
/// Iterate a set by value.
#[inline(never)]
fn walk_set<K>(m: std::collections::BTreeSet<K>) {
    for key in m { std::hint::black_box(key); }
}
/// The second copies of the JSON readers inline the drop of a `serde_json` error code and call the drop of its
/// `io::Error` out of line. Extra users of that drop in the reader's own codegen unit have the same effect here.
#[cfg(feature = "second")]
mod second {
    type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
    pub trait KeepIoDrop { fn one<T>(&mut self, e: std::io::Error); fn two<T>(&mut self, e: [std::io::Error; 2]); }
    impl KeepIoDrop for Reader {
        #[inline(never)] fn one<T>(&mut self, e: std::io::Error) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
        #[inline(never)] fn two<T>(&mut self, e: [std::io::Error; 2]) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
    }
    pub fn keep() { std::hint::black_box([<Reader as KeepIoDrop>::one::<u8> as *const (), <Reader as KeepIoDrop>::two::<u8> as *const ()]); }
}
#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    #[cfg(feature = "walk")] every_walk();
    #[cfg(any(feature = "walk-lo", feature = "walk-hi"))] some_walks();
    #[cfg(feature = "rmp")] { use_it::<Option<InnerTime>>(b); use_it::<(InnerTime, InnerTime)>(b); use_it::<L1Map<InnerTime, InnerTime>>(b); use_it::<Option<Time>>(b); }
    walk::<exch::BoleToken, exch::Reserve>(std::hint::black_box(Default::default()));
    #[cfg(feature = "second")] second::keep();
    #[cfg(feature = "book")] book::run(b);
    #[cfg(feature = "book")] family::run(b);
    #[cfg(feature = "book")] locus::run(b);
    #[cfg(feature = "exchange")] exchange::run(b);
}

#[inline(never)]
#[cfg(any(feature = "walk", not(feature = "plain")))]
pub fn walks() {
    WalkIt::go(std::hint::black_box(<L1Map<User, EpochDelegation>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<User, L1Map<User, UserDelegation>>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<User, UserDelegation>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<User, ValidatorState>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<CValidator, Stake>>::default()));
    WalkIt::go(std::hint::black_box(<std::collections::BTreeSet<CValidator>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<Time, Vec<Withdrawal>>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<User, TotalWithdrawal>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<User, Vote>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<H160, Signature>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<CValidator, Signature>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<u64, HeightTime>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<CValidator, Wei>>::default()));
    WalkIt::go(std::hint::black_box(<std::collections::BTreeSet<User>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<CValidator, CValidatorProfile>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<User, Proposal>>::default()));
    WalkIt::go(std::hint::black_box(<std::collections::BTreeSet<CSigner>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<CSigner, Time>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<CSigner, RetiredSigner>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<User, StakingUserState>>::default()));
    WalkIt::go(std::hint::black_box(<std::collections::BTreeSet<NodeIp>>::default()));
    WalkIt::go(std::hint::black_box(<L1Map<CValidator, CValidatorState>>::default()));
}
/// A second by-value consumer of every map and set type, as the node's state transitions have.
pub trait WalkIt { fn go(self); }
impl<K: Ord, V> WalkIt for L1Map<K, V> { #[inline(always)] fn go(self) { if let Store::Large(m) = self.store { walk(m) } } }
impl<K> WalkIt for std::collections::BTreeSet<K> { #[inline(always)] fn go(self) { walk_set(self) } }

#[cfg(feature = "walk")]
fn every_walk() {
    agents::walks();
    book::walks();
    bridge::walks();
    exch::walks();
    #[cfg(any(feature = "sizes", feature = "exchange"))] exchange::walks();
    walks();
    locus::walks();
    #[cfg(any(feature = "sizes", feature = "exchange"))] misc::walks();
    oracle_hip3::walks();
    spot_evm::walks();
    trackers::walks();
    votes::walks();
}

/// The two copies of the state crate differ in which maps are also consumed by value: the size of a map's drop glue
/// tells (43 bytes when `BTreeMap::drop` stays out of line, 171 when it is inlined). `walk-lo` is the set seen in the
/// copy at 0x18….., `walk-hi` the one at 0x2f…..–0x48…... Without `plain` the modules' own `walks` functions are
/// compiled too and give every map one more consumer, although nothing calls them.
#[cfg(any(feature = "walk-lo", feature = "walk-hi"))]
fn some_walks() {
    use std::hint::black_box as b;
    use std::collections::BTreeSet;
    macro_rules! go { ($($t:ty;)*) => { $(WalkIt::go(b(<$t>::default()));)* } }
    go! { L1Map<User, Wei>; L1Map<Token, Wei>; L1Map<User, u64>; L1Map<User, L1Map<Token, Wei>>; L1Map<Token, UsdcPx>; L1Map<trackers::TokenName, User>;
        L1Map<User, book::BoleUserState>; L1Map<Validator, staking::ValidatorState>; L1Map<User, String>; L1Map<User, oracle_hip3::OutcomeDeployerState>;
        L1Map<CSigner, Time>; L1Map<User, StakingUserState>; L1Map<CValidator, Wei>; L1Map<User, Time>; L1Map<CValidator, Signature>; L1Map<CValidator, Stake>;
        BTreeSet<User>; BTreeSet<Oid>; BTreeSet<exch::Perp>; BTreeSet<Token>; BTreeSet<CValidator>; }
    #[cfg(feature = "walk-lo")]
    go! { L1Map<Token, small::EvmContract>; L1Map<Token, exch::TokenGenesis>; L1Map<User, (usize, misc::UtaKind)>; L1Map<User, BTreeSet<Token>>;
        L1Map<CValidator, misc::PublisherVisorVersionReport>; L1Map<exch::Date, Wei>; L1Map<User, exchange::EvmUserState>; }
    #[cfg(all(feature = "walk-lo", feature = "plain"))]
    go! { L1Map<User, exchange::ScheduledCancel>; L1Map<u64, HeightTime>; }
    #[cfg(feature = "walk-hi")]
    go! { L1Map<Token, Time>; L1Map<Token, spot_evm::QuoteTokenStatus>; L1Map<spot_evm::TokenId, Token>; L1Map<UserNonce, Time>; }
}
