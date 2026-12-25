#![allow(unsafe_code)]
#![allow(dead_code)]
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
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map or a sequence of tuples")
            }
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
                        f.write_str(&format!("{}{} for {}", "u64", "", stringify!($private)))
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
                        f.write_str(&format!("{}{} for {}", "i64", "", stringify!($private)))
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
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Time(InnerTime);
struct TimeVisitor;
impl<'de> Visitor<'de> for TimeVisitor {
    type Value = Time;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("tuple struct Time") }
    #[inline]
    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<Time, D::Error> { InnerTime::deserialize(d).map(Time) }
    #[inline]
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<Time, A::Error> {
        match s.next_element()? { Some(t) => Ok(Time(t)), None => Err(de::Error::invalid_length(0, &"tuple struct Time with 1 element")) }
    }
}
/// Build device: the node keeps the reader of a time (0x269ee20) as a function of its own.
#[inline(never)]
fn read_time<'de, D: Deserializer<'de>>(d: D) -> Result<Time, D::Error> { d.deserialize_newtype_struct("Time", TimeVisitor) }
/// What serde derives for the newtype. Only a deserializer passed by reference (one word) goes through `read_time`; the stand-in
/// deserializer that serde uses for a missing field (a string, two words) stays inline, as in the node.
impl<'de> Deserialize<'de> for Time {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if std::mem::size_of::<D>() == std::mem::size_of::<usize>() { read_time(d) } else { d.deserialize_newtype_struct("Time", TimeVisitor) }
    }
}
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
#[derive(De)] pub struct HashHardQuorum<H> { #[serde(alias = "l1_hash")] pub h: H, #[serde(alias = "hot_user_to_signature")] pub a: L1Map<H160, Signature>, #[serde(alias = "hard_voter_to_signature")] pub b: L1Map<CValidator, Signature> }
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
    pub fn unix_epoch() -> Time { Time(InnerTime(DateTime { date: std::num::NonZeroI32::new(0xf6401a).unwrap(), secs: 0, nanos: 0 })) }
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
pub mod seqel;
pub mod vecseq;
pub mod access;
#[allow(non_snake_case)] pub mod spot_evm;
pub mod bridge;
pub mod agents;
pub mod votes;
pub mod risk;
pub mod records;
#[allow(non_snake_case)] pub mod exch;
#[allow(non_snake_case)] pub mod book;
#[allow(non_snake_case)] pub mod trackers;
#[allow(non_snake_case)] pub mod oracle_hip3;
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
                        f.write_str(&format!("{}{} for {}", "u64", "", stringify!($private)))
                    }
                    fn visit_u64<E: de::Error>(self, v: u64) -> Result<$private, E> {
                        std::num::NonZeroU64::new(v).map($private).ok_or_else(|| E::custom(format!("invalid value {} for {} when visiting u64", v, stringify!($private))))
                    }
                    fn visit_i64<E: de::Error>(self, v: i64) -> Result<$private, E> {
                        u64::try_from(v).ok().and_then(std::num::NonZeroU64::new).map($private).ok_or_else(|| E::custom(format!("invalid value {} for {} when visiting i64", v, stringify!($private))))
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
type JStrReader<'a> = serde_json::de::Deserializer<serde_json::de::StrRead<'a>>;
type JSliceReader<'a> = serde_json::de::Deserializer<serde_json::de::SliceRead<'a>>;
type JIoReader = serde_json::de::Deserializer<serde_json::de::IoRead<std::io::BufReader<std::fs::File>>>;

struct CaptureAll;
impl serde::Deserializer<'static> for CaptureAll {
    type Error = serde_json::Error;
    fn deserialize_any<V: Visitor<'static>>(self, _: V) -> Result<V::Value, Self::Error> { Err(serde::de::Error::custom("x")) }
    fn deserialize_struct<V: Visitor<'static>>(self, _: &'static str, _: &'static [&'static str], _: V) -> Result<V::Value, Self::Error> {
        std::hint::black_box(<&'static mut JStrReader<'static> as serde::Deserializer<'static>>::deserialize_struct::<V> as fn(_, _, _, _) -> _);
        std::hint::black_box(<&'static mut JSliceReader<'static> as serde::Deserializer<'static>>::deserialize_struct::<V> as fn(_, _, _, _) -> _);
        std::hint::black_box(<&'static mut JIoReader as serde::Deserializer<'static>>::deserialize_struct::<V> as fn(_, _, _, _) -> _);
        std::hint::black_box(<serde_json::Value as serde::Deserializer<'static>>::deserialize_struct::<V> as fn(_, _, _, _) -> _);
        Err(serde::de::Error::custom("x"))
    }
    serde::forward_to_deserialize_any! {
        <V: Visitor<'static>>
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit
        unit_struct newtype_struct seq tuple tuple_struct map enum identifier ignored_any
    }
}

trait KeepIoDrop {
    fn one<T>(&mut self, p: *mut std::io::Error);
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]);
}
impl KeepIoDrop for JStrReader<'static> {
    #[inline(never)]
    fn one<T>(&mut self, p: *mut std::io::Error) { std::hint::black_box(core::mem::size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
    #[inline(never)]
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]) { std::hint::black_box(core::mem::size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
}
impl KeepIoDrop for JSliceReader<'static> {
    #[inline(never)]
    fn one<T>(&mut self, p: *mut std::io::Error) { std::hint::black_box(core::mem::size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
    #[inline(never)]
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]) { std::hint::black_box(core::mem::size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
}

struct WideErr(u64);
struct NarrowErr(u8);
impl serde::de::Expected for WideErr { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) } }
impl serde::de::Expected for NarrowErr { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "q{}", self.0) } }

#[inline(never)]
pub fn keep_drop_band() {
    #[cfg(feature = "second")]
    std::hint::black_box([
        <JStrReader<'static> as KeepIoDrop>::one::<u8> as *const (),
        <JStrReader<'static> as KeepIoDrop>::two::<u8> as *const (),
        <JSliceReader<'static> as KeepIoDrop>::one::<u8> as *const (),
        <JSliceReader<'static> as KeepIoDrop>::two::<u8> as *const (),
    ]);
    #[cfg(not(feature = "second"))]
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
}

#[inline(never)]
pub fn keep_ignore_band(d1: &mut JStrReader<'static>, d2: &mut JSliceReader<'static>, d3: &mut JIoReader) -> (Result<de::IgnoredAny, serde_json::Error>, Result<de::IgnoredAny, serde_json::Error>, Result<de::IgnoredAny, serde_json::Error>) {
    (Deserialize::deserialize(d1), Deserialize::deserialize(d2), Deserialize::deserialize(d3))
}

#[inline(never)]
pub fn keep_errors_band(n: usize, m: usize, a: u64, b: u8) -> [serde_json::Error; 4] {
    use serde::de::Error as _;
    [
        serde_json::Error::invalid_length(n, &WideErr(a)),
        serde_json::Error::invalid_length(m, &NarrowErr(b)),
        serde_json::Error::invalid_type(de::Unexpected::Unsigned(a), &WideErr(a)),
        serde_json::Error::invalid_type(de::Unexpected::Unsigned(n as u64), &NarrowErr(b)),
    ]
}

pub fn use_it<T: de::DeserializeOwned>(b: &[u8]) {
    let s = std::str::from_utf8(b).unwrap_or("");
    let _ = std::hint::black_box(serde_json::from_str::<T>(s));
}
/// Hands a map on to another record's own map reader.
struct MapOf<T>(PhantomData<T>);
impl<'de, T: Deserialize<'de>> Visitor<'de> for MapOf<T> {
    type Value = T;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("a map") }
    fn visit_map<A: MapAccess<'de>>(self, a: A) -> Result<T, A::Error> { T::deserialize(de::value::MapAccessDeserializer::new(a)) }
}
fn from_map<'a, T: Deserialize<'a>>(b: &'a [u8]) { let _ = std::hint::black_box(rmp_serde::Deserializer::from_read_ref(b).deserialize_map(MapOf::<T>(PhantomData))); }
/// The same record behind an option, in a pair and in a list.
pub fn contexts<T: de::DeserializeOwned>(b: &[u8]) { use_it::<Option<T>>(b); use_it::<(T, T)>(b); use_it::<Vec<T>>(b); }
/// Iterate a map by value, as the state transitions do.
#[inline(never)]
pub fn walk<K, V>(m: std::collections::BTreeMap<K, V>) {
    {
        for row in m { std::hint::black_box(row); }
    }
}
/// Iterate a set by value.
#[inline(never)]
pub fn walk_set<K>(m: std::collections::BTreeSet<K>) {
    for key in m { std::hint::black_box(key); }
}
#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    std::hint::black_box([keep_drop_band as *const (), keep_ignore_band as *const (), keep_errors_band as *const ()]);
    let mut de = rmp_serde::Deserializer::from_read_ref(b);
    let _ = std::hint::black_box((&mut de).deserialize_seq(de::IgnoredAny));
    access::run(b);
    #[cfg(feature = "each")]
    each(b);
}
/// Every record on its own.
#[inline(never)]
fn each(b: &[u8]) {
    use_it::<Delegations>(b);
    use_it::<CStaking>(b);
    small::run(b);
    seqel::run(b);
    vecseq::run(b);
    spot_evm::run(b);
    bridge::run(b);
    agents::run(b);
    votes::run(b);
    records::run(b);
    exch::run(b);
    book::run(b);
    trackers::run(b);
    oracle_hip3::run(b);
    std::hint::black_box(missing::jail_votes());
    contexts::<CStaking>(b);
    use_it::<staking::Staking>(b);
    use_it::<CValidatorAction>(b);
    use_it::<std::collections::BTreeSet<User>>(b);
    use_it::<std::collections::BTreeSet<CValidator>>(b);
    use_it::<EpochTracker<std::collections::BTreeSet<User>>>(b);
    use_it::<EpochTracker<CValidatorStakes>>(b);
    use_it::<EpochTracker<std::collections::BTreeSet<H160>>>(b);
    use_it::<CValidatorState>(b);
    use_it::<L1Map<CValidator, CValidatorState>>(b);
    use_it::<RetiredSigner>(b);
    use_it::<L1Map<CSigner, RetiredSigner>>(b);
    use_it::<PendingWithdrawals>(b);
    use_it::<L1Map<User, Proposal>>(b);
    use_it::<BucketGuard>(b);
    use_it::<Option<std::net::Ipv4Addr>>(b);
    use_it::<Vec<std::net::Ipv4Addr>>(b);
    use_it::<Vec<NodeIp>>(b);
    use_it::<HashSignatureTracker<L1Hash>>(b);
    use_it::<HashSignatureTracker<AbciDigest>>(b);
    use_it::<EpochVote>(b);
    use_it::<TrackersA>(b);
    use_it::<VoteTrackerInner<NoopHardQuorumPolicy, H160, (), H160, NoVoter, Time>>(b);
    use_it::<TrackersB>(b);
    contexts::<HashSignatureTracker<AbciDigest>>(b);
    contexts::<UserUsd>(b);
    contexts::<UserNonce>(b);
    contexts::<Duration>(b);
    walk::<User, Wei>(std::hint::black_box(Default::default()));
    walk_set::<User>(std::hint::black_box(Default::default()));
    risk::run(b);
    walk::<Validator, staking::ValidatorState>(std::hint::black_box(Default::default()));
    use_it::<L1Map<CValidator, CValidatorProfile>>(b);
    use_it::<L1Map<CSigner, Time>>(b);
    use_it::<L1Map<CValidator, Wei>>(b);
    use_it::<Option<Time>>(b);
    use_it::<Option<InnerTime>>(b);
    use_it::<(InnerTime, InnerTime)>(b);
    use_it::<L1Map<InnerTime, InnerTime>>(b);
    use_it::<L1Map<User, Time>>(b);
    use_it::<(Time, Time)>(b);
    use_it::<std::collections::BTreeSet<NodeIp>>(b);
    use_it::<L1Map<User, u64>>(b);
    use_it::<L1Map<User, NRounds>>(b);
    use_it::<Vec<NRounds>>(b);
    use_it::<(NRounds, NRounds)>(b);
    use_it::<Option<NRounds>>(b);
    use_it::<L1Map<Hash32, NRounds>>(b);
    use_it::<L1Map<H160, NRounds>>(b);
    use_it::<(User, NRounds)>(b);
    use_it::<L1Map<User, UsdcBigSpotNtl>>(b);
    use_it::<Vec<UsdcBigSpotNtl>>(b);
    use_it::<(UsdcBigSpotNtl, UsdcBigSpotNtl)>(b);
    use_it::<Option<UsdcBigSpotNtl>>(b);
    use_it::<L1Map<User, Ntl>>(b);
    use_it::<Vec<Ntl>>(b);
    use_it::<(Ntl, Ntl)>(b);
    use_it::<Option<Ntl>>(b);
    use_it::<L1Map<User, Sz>>(b);
    use_it::<Vec<Sz>>(b);
    use_it::<(Sz, Sz)>(b);
    use_it::<Option<Sz>>(b);
    use_it::<Vec<Wei>>(b);
    use_it::<(Wei, Wei)>(b);
    use_it::<Option<Wei>>(b);
    use_it::<L1Map<User, H160>>(b);
    use_it::<L1Map<Hash32, Wei>>(b);
    use_it::<Vec<Hash32>>(b);
    use_it::<Vec<User>>(b);
    use_it::<Vec<H160>>(b);
    use_it::<L1Map<H160, Wei>>(b);
    use_it::<(User, Wei)>(b);
    use_it::<Option<User>>(b);
}
