//! 0x2789b10: MessagePack map reader of the validator-to-state map inside the staking delegations. MIT.
//! Reduced from the independently written types of RE-008-alt-state-type-decoders.
#![forbid(unsafe_code)]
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
pub struct Delegations { pub user_to_delegations: L1Map<User, L1Map<User, UserDelegation>>, pub validator_to_state: L1Map<CValidator, ValidatorState> }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CValidator(pub Address);

/// Entry points that keep the readers. The JSON reader is not claimed; it only affects codegen units.
#[inline(never)]
pub fn keep() -> usize {
    let b = std::hint::black_box(&[][..]);
    std::hint::black_box(rmp_serde::from_slice::<Delegations>(b)).is_ok() as usize
        + std::hint::black_box(serde_json::from_slice::<L1Map<User, ValidatorState>>(b)).is_ok() as usize
}
