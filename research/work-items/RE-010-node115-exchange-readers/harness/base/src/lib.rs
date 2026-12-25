//! Keys and containers that the state records share, and the pattern for nested records that stay calls.
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::hash::{BuildHasher, Hash};
use std::marker::PhantomData;

pub mod stream;
pub mod time;

/// A 20-byte account address; the text and byte readers are not modelled.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct User(pub [u8; 20]);
impl<'de> Deserialize<'de> for User {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = u64::deserialize(d)?;
        let mut b = [0; 20];
        b[..8].copy_from_slice(&v.to_le_bytes());
        Ok(User(std::hint::black_box(b)))
    }
}
/// A 20-byte contract address: another type than `User`, because the node has separate readers for sets of the two.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub [u8; 20]);
impl<'de> Deserialize<'de> for Address {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let User(b) = User::deserialize(d)?;
        Ok(Address(std::hint::black_box(b)))
    }
}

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
pub fn cautious<T>(hint: Option<usize>) -> usize {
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

/// An insertion-ordered map stored as a sequence of pairs; a repeated key is an error.
pub struct SeqMap<K, V, S = std::hash::RandomState>(pub indexmap::IndexMap<K, V, S>);
impl<K, V, S: Default> Default for SeqMap<K, V, S> { fn default() -> Self { SeqMap(indexmap::IndexMap::default()) } }
impl<'de, K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: Default + BuildHasher> Deserialize<'de> for SeqMap<K, V, S> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Pairs<K, V, S>(PhantomData<(K, V, S)>);
        impl<'de, K: Deserialize<'de> + Eq + Hash, V: Deserialize<'de>, S: Default + BuildHasher> Visitor<'de> for Pairs<K, V, S> {
            type Value = SeqMap<K, V, S>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "a sequenced map") }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<SeqMap<K, V, S>, A::Error> {
                let mut map = indexmap::IndexMap::with_capacity_and_hasher(cautious::<(K, V)>(a.size_hint()), S::default());
                while let Some((k, v)) = a.next_element()? {
                    if map.insert(k, v).is_some() { return Err(de::Error::custom("duplicate key".to_string())); }
                }
                Ok(SeqMap(map))
            }
        }
        d.deserialize_seq(Pairs(PhantomData))
    }
}

/// Words of a nested record that no compared function looks at.
#[derive(Clone, Copy)] pub struct Fill<const N: usize>(pub [u64; N]);
impl<'de, const N: usize> Deserialize<'de> for Fill<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; Ok(std::hint::black_box(Fill([v; N]))) }
}
/// The first word of a record that starts with a vector: its capacity leaves the values above `isize::MAX` unused.
pub struct Cap(pub std::mem::ManuallyDrop<Vec<u64>>);
impl<'de> Deserialize<'de> for Cap {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; Ok(std::hint::black_box(Cap(std::mem::ManuallyDrop::new(vec![v])))) }
}
/// A nested record of which only the first field, the size and the fact that it owns something are modelled. Its drop
/// glue has fourteen calls: too long to be inlined, so it stays a function of the calling unit, as in the node.
pub struct Owner(pub u64);
impl Drop for Owner { #[inline(never)] fn drop(&mut self) { assert!(!std::hint::black_box(self as *mut Self).is_null()); } }
impl<'de> Deserialize<'de> for Owner {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; Ok(std::hint::black_box(Owner(v))) }
}
#[macro_export]
macro_rules! owning_record { ($name:ident, $first:ty, $words:literal) => {
    #[derive(De)] #[repr(C)]
    pub struct $name {
        pub first: $first, pub a: $crate::Owner, pub b: $crate::Owner, pub c: $crate::Owner, pub d: $crate::Owner, pub e: $crate::Owner, pub f: $crate::Owner, pub g: $crate::Owner,
        pub h: $crate::Owner, pub i: $crate::Owner, pub j: $crate::Owner, pub k: $crate::Owner, pub l: $crate::Owner, pub m: $crate::Owner, pub n: $crate::Owner, pub rest: $crate::Fill<$words>,
    }
} }

