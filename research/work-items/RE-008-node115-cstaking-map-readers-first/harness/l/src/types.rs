//! Types of the staking state as its readers see them. Field names come from strings of the node, type names are descriptive.
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize as De;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::marker::PhantomData;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl std::hash::Hash for H160 { fn hash<H: std::hash::Hasher>(&self, h: &mut H) { h.write(&self.0) } }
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
/// The key of a proposal, 32 bytes.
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
/// `base/src/l1_map`: sorted ring up to 64 rows, tree above that.
pub enum Store<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct L1Map<K, V> { pub store: Store<K, V> }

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

/// `chrono::NaiveDateTime` as the decoder callers see it: 12 bytes with a nonzero date word.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime { date: std::num::NonZeroI32, secs: u32, nanos: u32 }
/// 1970-01-01T00:00:00.
impl Default for DateTime {
    fn default() -> Self { DateTime { date: std::num::NonZeroI32::new(1970 << 13 | 1 << 4 | 0xa).unwrap(), nanos: 0, secs: 0 } }
}
impl<'de> Deserialize<'de> for DateTime {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = DateTime;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("a formatted date and time string") }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<DateTime, E> { parse_date_time(v).map_err(E::custom) }
        }
        d.deserialize_str(V)
    }
}
#[inline(never)]
fn parse_date_time(v: &str) -> Result<DateTime, &'static str> {
    let mut w = v.split('-').map(|x| x.parse::<i32>().unwrap_or(0));
    let date = w.next().and_then(std::num::NonZeroI32::new).ok_or("input contains invalid characters")?;
    Ok(DateTime { date, secs: w.next().unwrap_or(0) as u32, nanos: w.next().unwrap_or(0) as u32 })
}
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
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Unvalidated<T>(pub T);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum NodeIp { Ip(std::net::Ipv4Addr) }
/// A profile without a commission is read as the whole reward, 10,000 basis points.
fn whole_bps() -> u64 { 10_000 }
#[derive(De)] pub struct CValidatorProfile { pub node_ip: NodeIp, pub name: String, pub description: String, #[serde(default)] pub delegations_disabled: bool, #[serde(default = "whole_bps")] pub commission_bps: u64, pub signer: CSigner }
#[derive(De)] pub struct Stake { #[serde(rename = "e", alias = "effective", default)] pub effective: Wei, #[serde(rename = "t", alias = "target", default)] pub target: Wei }
#[derive(De)] pub struct CValidatorStakes { pub max_n_validators: Option<usize>, pub validator_to_stake: L1Map<CValidator, Stake>, #[serde(default)] pub hv: BTreeSet<CValidator> }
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
pub struct RawSignatureTracker<P, K: Ord, V: Ord, A: Ord, B: Ord, S> { pub name: String, pub hsc: P, pub i: L1Map<K, UniqueKeyState<V, A, B, S>> }
impl<P, K: Ord, V: Ord, A: Ord, B: Ord, S> RawSignatureTracker<P, K, V, A, B, S> {
    pub fn new(name: &str, hsc: P) -> Self { let i = L1Map::default(); Self { name: name.to_string(), hsc, i } }
}
/// A voter type with no values: the tracker leaves that side empty.
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum NoVoter {}
#[derive(De)] pub struct NoopHardQuorumPolicy;
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Nonce(pub u64);
/// Seconds as a float: zero or a positive finite value.
#[derive(Clone, Copy, Default)]
pub struct Duration(f64);
impl Duration { pub fn new(v: f64) -> Option<Self> { if (0.0..f64::INFINITY).contains(&v) { Some(Self(v)) } else { None } } }
impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = f64::deserialize(d)?;
        Duration::new(v).ok_or_else(|| de::Error::custom("invalid Duration"))
    }
}
/// The stakes a vote is weighed with.
#[derive(De)] pub struct L1VoteStakes { pub vas: L1Map<CValidator, Wei>, pub qsf: f64 }
#[derive(De)] pub struct ActionTracker { pub eti: Time, pub qre: bool, pub sta: L1VoteStakes }
/// Stake a user holds outside any delegation, and how long it stays locked.
#[derive(De)] pub struct StakingUserState { pub b: Wei, pub l: Time }
type AddressVotes = RawSignatureTracker<NoopHardQuorumPolicy, CSigner, (), CSigner, NoVoter, Time>;
/// Parts of the staking state that older snapshots lack.
pub mod missing {
    use super::*;
    #[inline(never)] pub fn jail_votes() -> AddressVotes { RawSignatureTracker::new("jail vote tracker", NoopHardQuorumPolicy) }
    /// 1970-01-01 in chrono's packed year, ordinal and flags.
    #[inline] pub fn unix_epoch() -> Time {
        let (year, ordinal, flags) = (i32::try_from(1970u32).unwrap(), i32::try_from(16u32).unwrap(), i32::try_from(10u32).unwrap());
        Time(InnerTime(DateTime { date: std::num::NonZeroI32::new(year << 13 | ordinal | flags).unwrap(), secs: 0, nanos: 0 }))
    }
    pub fn one_hour() -> std::num::NonZeroU64 { std::num::NonZeroU64::new(3_600).unwrap() }
    pub fn one_day() -> Duration { Duration(86_400.0) }
    pub fn ten_seconds() -> Duration { Duration(10.0) }
    pub fn ten_days() -> Duration { Duration(864_000.0) }
}
/// The chain's validator staking state.
#[derive(De)] pub struct CStaking {
    pub stakes: EpochTracker<CValidatorStakes>, pub allowed_validators: BTreeSet<CValidator>, pub allow_all_validators: bool,
    pub broadcasters: BTreeSet<User>, pub validator_to_profile: L1Map<CValidator, CValidatorProfile>, pub delegations: Delegations,
    pub proposals: L1Map<Hash32, Proposal>, pub stakes_decay_bucket_guard: BucketGuard, pub jailed_signers: EpochTracker<BTreeSet<CSigner>>,
    #[serde(default = "missing::jail_votes")] pub jvt: AddressVotes, pub jail_until: L1Map<CSigner, Time>, pub signer_to_last_manual_unjail_time: L1Map<CSigner, Time>,
    #[serde(default)] pub retired_signers: L1Map<CSigner, RetiredSigner>, #[serde(default)] pub native_token_reserve: Option<Wei>,
    pub stage_reward_bucket_guard: BucketGuard, pub validator_to_staged_rewards: L1Map<CValidator, Wei>, pub distribute_reward_bucket_guard: BucketGuard,
    pub user_states: L1Map<User, StakingUserState>, pub pending_withdrawals: PendingWithdrawals, pub self_delegation_requirement: Wei,
    #[serde(default)] pub disabled_validators: BTreeSet<CValidator>, #[serde(default)] pub disabled_node_ips: BTreeSet<NodeIp>,
    #[serde(default)] pub validator_to_state: L1Map<CValidator, CValidatorState>, #[serde(default = "missing::unix_epoch")] pub lsc: Time,
    #[serde(default = "missing::one_day")] pub gms: Duration, #[serde(default = "missing::ten_days")] pub vms: Duration,
}
