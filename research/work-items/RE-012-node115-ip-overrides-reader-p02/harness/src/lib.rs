#![allow(dead_code)]
//! MessagePack decoder of the gossip priority override file record of node #115:
//! `IpOverrides { enabled: bool, ip_to_override_index: L1Map<Ipv4Addr, usize> }`. The field names are the keys of
//! the #115 field visitor 0x1839920 (`enabled`, `ip_to_override_index`); both fields default when absent.
//! `F1`..`F3` are stand-in records: they only give `BoolVisitor::visit_u8` enough users to stay out of line, as in #115.
use serde::{de, Deserialize as De, Deserialize, Deserializer};
use serde::de::{Visitor, SeqAccess, MapAccess};
use std::{collections::{BTreeMap, VecDeque}, fmt, marker::PhantomData, net::Ipv4Addr};
/// `base/src/l1_map`: sorted ring up to 64 rows, tree above that.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }

impl<K, V> Default for L1Map<K, V> { fn default() -> Self { Self::Small(VecDeque::new()) } }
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
#[derive(De)]
pub struct IpOverrides { #[serde(default)] pub enabled: bool, #[serde(default)] pub ip_to_override_index: L1Map<Ipv4Addr, usize> }
#[derive(De)] pub struct F1 { pub a: bool, pub b: u64 }
#[derive(De)] pub struct F2 { pub a: u32, pub b: bool }
#[derive(De)] pub struct F3 { pub a: bool, pub b: bool, pub c: String }
#[inline(never)]
fn use_it<'a, T: Deserialize<'a>>(b: &'a [u8]) { let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b)); }
/// Stand-in user: reads a value with `deserialize_seq(IgnoredAny)`, so `any_inner::<IgnoredAny>` is called with
/// `allow_bytes` false as well as true and keeps it as an argument (the #115 copy at 0x19ccaf0 takes it in EDX).
#[inline(never)]
fn skip_seq(b: &[u8]) {
    let mut d = rmp_serde::Deserializer::from_read_ref(b);
    let _ = std::hint::black_box(serde::Deserializer::deserialize_seq(&mut d, serde::de::IgnoredAny));
}
/// Stand-in user: a second owner of `BTreeMap<Ipv4Addr, usize>` that drops it out of line, so the map destructor
/// keeps more than one caller (the #115 reader calls the 845-byte destructor at 0x2476790 twice).
#[inline(never)]
fn collect_rows(v: Vec<(Ipv4Addr, usize)>) -> usize {
    let m: BTreeMap<Ipv4Addr, usize> = v.into_iter().collect();
    std::hint::black_box(&m);
    m.len()
}
/// Entry point for the binary: every reader this harness compiles.
pub fn exercise(b: &[u8]) { use_it::<IpOverrides>(b); use_it::<F1>(b); use_it::<F2>(b); use_it::<F3>(b); skip_seq(b); std::hint::black_box(collect_rows(std::hint::black_box(Vec::new()))); }
