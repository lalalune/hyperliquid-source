#![allow(dead_code, non_snake_case, private_interfaces)]
#![forbid(unsafe_code)]
// Map and volume model adapted from RE-004-node115-fee-state-visitors (MIT).
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize as De, Deserialize, Deserializer,
};
use std::collections::{BTreeMap, VecDeque};
use std::{fmt, marker::PhantomData};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
enum Store<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct L1Map<K, V> {
    store: Store<K, V>,
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self {
            store: Store::Small(VecDeque::new()),
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    /// Rows of 272 bytes and more keep a ring only when empty.
    const RING_ROWS: usize = if std::mem::size_of::<(K, V)>() >= 272 {
        0
    } else {
        64
    };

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
            Self {
                store: Store::Large(rows.into_iter().collect()),
            }
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self {
                store: Store::Small(ring),
            }
        }
    }
}

/// serde's preallocation bound: at most 1 MiB of rows.
fn cautious<T>(hint: Option<usize>) -> usize {
    std::cmp::min(hint.unwrap_or(0), (1024 * 1024) / std::mem::size_of::<T>())
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for L1Map<K, V> {
    #[cfg_attr(not(warm), cold)]
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Rows<K, V>(PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Rows<K, V> {
            type Value = L1Map<K, V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map or a sequence of tuples")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_element::<(K, V)>()? {
                    rows.push(row);
                }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_entry::<K, V>()? {
                    rows.push(row);
                }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
        }
        if d.is_human_readable() {
            d.deserialize_any(Rows(PhantomData))
        } else {
            d.deserialize_seq(Rows(PhantomData))
        }
    }
}
#[derive(De, Default)]
struct ScaledVlm(u64);
#[derive(De, Default)]
struct RawVlm(u64);
#[derive(De, Default)]
struct Wei(u64);
#[derive(De, PartialEq, Eq, PartialOrd, Ord)]
struct Token(u64);
#[derive(De, PartialEq, Eq, PartialOrd, Ord)]
struct Date(chrono::NaiveDate);
#[derive(De)]
pub struct UserBalance {
    #[serde(default)]
    pub t: Wei,
    #[serde(default)]
    pub h: Wei,
    #[serde(default)]
    pub e: Wei,
}
#[derive(De, Default)]
pub struct AddCrossScaledVlm {
    #[serde(default)]
    pub a: ScaledVlm,
    #[serde(default)]
    pub c: ScaledVlm,
}
#[derive(De, Default)]
pub struct ScaledAndRawVlm {
    #[serde(default)]
    pub s: ScaledVlm,
    #[serde(default)]
    pub r: RawVlm,
}
#[derive(De, Default)]
pub struct DailyScaledVlms(pub L1Map<Date, AddCrossScaledVlm>);
#[derive(De)]
#[serde(rename = "UserState")]
pub struct SpotUserState {
    #[serde(default)]
    pub b: L1Map<Token, UserBalance>,
    #[serde(default)]
    pub D: DailyScaledVlms,
    #[serde(default)]
    pub S: ScaledAndRawVlm,
}
#[inline(never)]
// Sharing the consuming iterator keeps the tree step out of line.
fn into_sorted<K: Ord, V>(m: L1Map<K, V>) -> Vec<(K, V)> {
    match m.store {
        Store::Large(tree) => tree.into_iter().collect(),
        Store::Small(rows) => rows.into(),
    }
}
fn main() {
    let bytes = std::hint::black_box(&[][..]);
    if let Ok(s) = std::hint::black_box(rmp_serde::from_slice::<SpotUserState>(bytes)) {
        std::hint::black_box(into_sorted(s.b));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::value::SeqDeserializer;
    fn copied(s: &[u8]) -> Result<SpotUserState, rmp_serde::decode::Error> {
        SpotUserState::deserialize(SeqDeserializer::new(s.iter().copied()))
    }
    #[test]
    fn omitted_fields() {
        let s = copied(&[]).unwrap();
        assert!(into_sorted(s.b).is_empty());
        assert!(into_sorted(s.D.0).is_empty());
        assert_eq!((s.S.s.0, s.S.r.0), (0, 0));
    }
    #[test]
    fn invalid_byte() {
        for b in 0..=255 {
            let err = copied(&[b]).err().unwrap().to_string();
            assert!(
                err.contains("invalid type") && err.contains("a map or a sequence of tuples"),
                "{err}"
            );
            assert!(copied(&[b, 0, 0]).is_err());
        }
    }
    #[test]
    fn volume_errors() {
        for x in [0u8, 255] {
            let d = serde::de::value::U8Deserializer::<rmp_serde::decode::Error>::new(x);
            assert!(DailyScaledVlms::deserialize(d)
                .err()
                .unwrap()
                .to_string()
                .contains("tuple struct DailyScaledVlms"));
            assert!(ScaledAndRawVlm::deserialize(d)
                .err()
                .unwrap()
                .to_string()
                .contains("struct ScaledAndRawVlm"));
        }
    }
    #[test]
    fn bin_boundary() {
        let empty = rmp_serde::from_slice::<SpotUserState>(&[0xc4, 0]).unwrap();
        assert!(into_sorted(empty.b).is_empty());
        for data in [&[0xc4, 1][..], &[0xc4, 1, 0], &[0xc4, 1, 255]] {
            assert!(rmp_serde::from_slice::<SpotUserState>(data).is_err());
        }
    }
}
