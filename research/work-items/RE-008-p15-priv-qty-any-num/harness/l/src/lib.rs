#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize as De;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::marker::PhantomData;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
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
impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 20];
        d.deserialize_str(HexBytes { len: ExpectedLen::Exact(&mut bytes) })?;
        Ok(Address(bytes))
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash32(pub [u8; 32]);
impl<'de> Deserialize<'de> for Hash32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 32];
        d.deserialize_str(HexBytes { len: ExpectedLen::Exact(&mut bytes) })?;
        Ok(Hash32(bytes))
    }
}

/// `base/src/l1_map`: sorted ring up to 64 rows, tree above that.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }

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
            Self::Large(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self::Small(ring)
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

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub Address);
#[derive(De, Clone, Copy)]
pub struct NRounds(pub u64);
macro_rules! unsigned_qty {
    ($private:ident, $public:ident) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
                        let v = u64::try_from(v).or_else(|_| Err(E::custom(format!("invalid value {} for {} when visiting i64", v, stringify!($private)))))?; Ok($private(v))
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
        #[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $public(pub $private);
    };
}
unsigned_qty!(WeiPriv, Wei);
unsigned_qty!(SzPriv, Sz);
unsigned_qty!(NtlPriv, Ntl);
unsigned_qty!(BigNtlPriv, UsdcBigSpotNtl);
/// The signed counterpart: a u64 above i64::MAX is rejected.
macro_rules! signed_qty {
    ($private:ident, $public:ident) => {
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
                        let v = i64::try_from(v).or_else(|_| Err(E::custom(format!("invalid value {} for {} when visiting u64", v, stringify!($private)))))?; Ok($private(v))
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
        #[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $public(pub $private);
    };
}
signed_qty!(NtliPriv, Ntli);
signed_qty!(SziPriv, Szi);
/// Prices are never zero; a negative i64 is first refused as an intermediate u64.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PxPriv(std::num::NonZeroU64);
impl<'de> Deserialize<'de> for PxPriv {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = PxPriv;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&format!("{}{} for {}", "u64", "", "PxPriv"))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<PxPriv, E> {
                let v = std::num::NonZeroU64::new(v).ok_or(()).or_else(|_| Err(E::custom(format!("invalid value {} for PxPriv when visiting u64", v))))?; Ok(PxPriv(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<PxPriv, E> {
                let u = u64::try_from(v).or_else(|_| Err(E::custom(format!("invalid value {} for PxPriv converting to intermediate u64 when visiting i64", v))))?;
                let v = std::num::NonZeroU64::new(u).ok_or(()).or_else(|_| Err(E::custom(format!("invalid value {} for PxPriv when visiting i64", u))))?; Ok(PxPriv(v))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<PxPriv, A::Error> {
                let v = a.next_element::<std::num::NonZeroU64>()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let _ = a.next_element::<de::IgnoredAny>()?;
                Ok(PxPriv(v))
            }
        }
        d.deserialize_any(V)
    }
}
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Px(pub PxPriv);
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
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub DateTime);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidator(pub Address);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CSigner(pub Address);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Round(pub u64);
#[derive(De, Clone, Copy)] pub struct VoteWeight(pub u64);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct BridgeEpoch(pub u64);
#[derive(De, Clone, Copy)] pub struct Unvalidated<T>(pub T);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum NodeIp { Ip(std::net::IpAddr) }
pub mod staking {
    use super::*;
    #[derive(De)] pub struct ValidatorState { pub delegations: L1Map<User, Wei>, pub hot_user: User, pub cold_user: User }
    #[derive(De)] pub struct EpochState { pub validator_states: L1Map<User, ValidatorState>, pub start_time: Time }
    #[derive(De)] pub struct Staking {
        pub epoch_states: L1Map<BridgeEpoch, EpochState>, pub active_epoch: BridgeEpoch, pub cur_epoch_state: EpochState, pub cur_epoch: BridgeEpoch,
        pub epoch_duration_seconds: u64, pub allowed_validators: std::collections::BTreeSet<User>,
    }
}
#[derive(De)] pub struct CValidatorProfile { pub node_ip: NodeIp, pub name: String, pub description: String, pub delegations_disabled: bool, pub commission_bps: u64, pub signer: CSigner }
#[derive(De)] pub enum CValidatorAction {
    #[serde(rename_all = "snake_case")]
    ChangeProfile {
        node_ip: Option<NodeIp>, name: Option<String>, description: Option<String>, unjailed: bool,
        disable_delegations: Option<bool>, commission_bps: Option<Unvalidated<u64>>, signer: Option<Address>,
    },
    Register { profile: CValidatorProfile, unjailed: bool, initial_wei: Unvalidated<u64> },
    Unregister,
}
#[derive(De)] pub struct Stake { pub e: Wei, pub t: Wei }
#[derive(De)] pub struct CValidatorStakes { pub max_n_validators: usize, pub validator_to_stake: L1Map<CValidator, Stake>, pub hv: Option<std::collections::BTreeSet<CValidator>> }
#[derive(De)] pub struct CValidatorState { pub register_time: Time, pub last_signer_change_time: Time, pub delegations_blocked: bool }
#[derive(De)] pub struct RetiredSigner { pub validator: CValidator, pub last_epoch_round: Round }
#[derive(De)] pub struct EpochValues<V> { pub initial_round: Round, pub round_to_val: L1Map<Round, V> }
#[derive(De)] pub struct EpochTracker<V> { pub epoch_values: EpochValues<V>, pub current: V, pub period: NRounds, pub n_keep: usize, pub current_round: Round }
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
#[derive(De)] pub struct BucketGuardInner { last_bucket: u64, bucket_millis: u64 }

fn use_it<'a, T: Deserialize<'a>>(b: &'a [u8]) { let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b)); }
#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    let mut de = rmp_serde::Deserializer::from_read_ref(b);
    let _ = std::hint::black_box((&mut de).deserialize_seq(de::IgnoredAny));
    use_it::<Delegations>(b);
    use_it::<Ntli>(b);
    use_it::<Szi>(b);
    use_it::<Px>(b);
    use_it::<staking::Staking>(b);
    use_it::<CValidatorAction>(b);
    use_it::<std::collections::BTreeSet<User>>(b);
    use_it::<std::collections::BTreeSet<CValidator>>(b);
    use_it::<EpochTracker<std::collections::BTreeSet<User>>>(b);
    use_it::<EpochTracker<CValidatorStakes>>(b);
    use_it::<EpochTracker<std::collections::BTreeSet<Address>>>(b);
    use_it::<CValidatorState>(b);
    use_it::<L1Map<CValidator, CValidatorState>>(b);
    use_it::<RetiredSigner>(b);
    use_it::<L1Map<CSigner, RetiredSigner>>(b);
    use_it::<PendingWithdrawals>(b);
    use_it::<L1Map<User, Proposal>>(b);
    use_it::<BucketGuard>(b);
    use_it::<L1Map<CValidator, CValidatorProfile>>(b);
    use_it::<L1Map<CSigner, Time>>(b);
    use_it::<L1Map<CValidator, Wei>>(b);
    use_it::<Option<Time>>(b);
    use_it::<std::collections::BTreeSet<NodeIp>>(b);
    use_it::<L1Map<User, u64>>(b);
    use_it::<L1Map<User, NRounds>>(b);
    use_it::<Vec<NRounds>>(b);
    use_it::<(NRounds, NRounds)>(b);
    use_it::<Option<NRounds>>(b);
    use_it::<L1Map<Hash32, NRounds>>(b);
    use_it::<L1Map<Address, NRounds>>(b);
    use_it::<(User, NRounds)>(b);
    use_it::<L1Map<User, Wei>>(b);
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
    use_it::<L1Map<User, Address>>(b);
    use_it::<L1Map<Hash32, Wei>>(b);
    use_it::<Vec<Hash32>>(b);
    use_it::<Vec<User>>(b);
    use_it::<Vec<Address>>(b);
    use_it::<L1Map<Address, Wei>>(b);
    use_it::<(User, Wei)>(b);
    use_it::<Option<User>>(b);
}
