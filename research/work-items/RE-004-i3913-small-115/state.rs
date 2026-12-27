#![allow(dead_code, non_snake_case, private_interfaces)]
#![forbid(unsafe_code)]
//! RE-004 #3913. Copied-byte visitor at node #115 VA 0x4816260.
//! Map and volume projection adapted from RE-004-fees-byte-state (MIT).
//! Position layout follows RE-004-node115-fee-state-visitors (MIT).
//! Nested ordinary map decoding and quantity conversion are outside this test.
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
    #[cold]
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
#[serde(remote = "Self")]
struct ScaledVlm(u64);
#[derive(De, Default)]
struct RawVlm(u64);
#[derive(De, PartialEq, Eq, PartialOrd, Ord)]
struct Date(chrono::NaiveDate);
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
#[derive(De, Default)]
#[serde(remote = "Self")]
struct Ntli(i64);
#[derive(De, Default)]
#[serde(remote = "Self")]
struct Time(chrono::NaiveDateTime);
#[derive(De, Default)]
struct Szi(i64);
#[derive(De, Default)]
struct Ntl(u64);
#[derive(De, PartialEq, Eq, PartialOrd, Ord)]
struct Perp(usize);
#[derive(De, Default)]
#[serde(default)]
struct CumFunding {
    #[serde(rename = "a", alias = "all_time")]
    all_time: Ntli,
    #[serde(rename = "o", alias = "since_open")]
    since_open: Ntli,
    #[serde(rename = "c", alias = "since_change")]
    since_change: Ntli,
}
#[derive(De)]
struct RawLeverage(std::num::NonZeroU32);
#[derive(De)]
enum Leverage {
    #[serde(rename = "C", alias = "Cross")]
    Cross(RawLeverage),
    #[serde(rename = "I", alias = "Isolated")]
    Isolated {
        #[serde(rename = "l", alias = "leverage")]
        leverage: RawLeverage,
        #[serde(rename = "u", alias = "raw_usd")]
        raw_usd: Ntli,
    },
}
impl Default for Leverage {
    fn default() -> Self {
        Leverage::Cross(RawLeverage(std::num::NonZeroU32::new(20).unwrap()))
    }
}
fn table_20() -> std::num::NonZeroU32 {
    std::num::NonZeroU32::new(20).unwrap()
}
#[derive(De)]
struct Position {
    #[serde(rename = "s", alias = "szi", default)]
    szi: Szi,
    #[serde(rename = "l", alias = "leverage", default)]
    leverage: Leverage,
    #[serde(default = "table_20")]
    M: std::num::NonZeroU32,
    #[serde(rename = "f", alias = "cum_funding", default)]
    cum_funding: CumFunding,
    #[serde(rename = "e", alias = "entry_ntl", default)]
    entry_ntl: Ntl,
}
#[derive(De, Default)]
#[serde(remote = "Self")]
struct PositionMap {
    #[serde(rename = "p", alias = "perp_to_position", default)]
    perp_to_position: L1Map<Perp, Position>,
    #[serde(rename = "n", alias = "n_open_positions", default)]
    n_open_positions: usize,
}

// Retain these readers out of line, as observed in the target caller. The
// inherent deserializer comes from the remote derive on each type itself.
macro_rules! separate_reader {
    ($name:ident) => {
        impl<'de> Deserialize<'de> for $name {
            #[inline(never)]
            #[cold]
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                $name::deserialize(d)
            }
        }
    };
}
separate_reader!(Ntli);
separate_reader!(Time);
separate_reader!(PositionMap);
separate_reader!(ScaledVlm);

#[derive(De)]
#[serde(rename = "UserState")]
pub struct PerpUserState {
    #[serde(default)]
    u: Ntli,
    #[serde(default)]
    p: PositionMap,
    #[serde(default)]
    D: DailyScaledVlms,
    #[serde(default)]
    #[cfg(not(optional_time))]
    l: Time,
    #[serde(default)]
    #[cfg(optional_time)]
    l: Option<Time>,
    #[serde(default)]
    S: ScaledAndRawVlm,
    #[serde(default)]
    r: ScaledVlm,
}
fn main() {
    let bytes = std::hint::black_box(&[][..]);
    let _ = std::hint::black_box(rmp_serde::from_slice::<PerpUserState>(bytes));
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmp_serde::decode::Error;
    use serde::de::value::{SeqDeserializer, U8Deserializer};
    use std::mem::{offset_of, size_of};

    fn copied(bytes: &[u8]) -> Result<PerpUserState, Error> {
        PerpUserState::deserialize(SeqDeserializer::new(bytes.iter().copied()))
    }

    #[test]
    fn stores_and_row_strides() {
        assert_eq!(size_of::<PerpUserState>(), 0x78);
        assert_eq!(offset_of!(PerpUserState, p), 0);
        assert_eq!(offset_of!(PositionMap, n_open_positions), 0x20);
        assert_eq!(offset_of!(PerpUserState, D), 0x28);
        assert_eq!(offset_of!(PerpUserState, u), 0x48);
        assert_eq!(offset_of!(PerpUserState, S), 0x50);
        assert_eq!(offset_of!(PerpUserState, r), 0x60);
        assert_eq!(offset_of!(PerpUserState, l), 0x68);
        assert_eq!(size_of::<(Perp, Position)>(), 72);
        assert_eq!(size_of::<(Date, AddCrossScaledVlm)>(), 24);
    }

    fn check_defaults(s: PerpUserState) {
        assert!(matches!(s.p.perp_to_position.store, Store::Small(ring) if ring.is_empty()));
        assert_eq!(s.p.n_open_positions, 0);
        assert!(matches!(s.D.0.store, Store::Small(ring) if ring.is_empty()));
        assert_eq!((s.u.0, s.S.s.0, s.S.r.0, s.r.0), (0, 0, 0, 0));
        assert_eq!(s.l.0, chrono::DateTime::UNIX_EPOCH.naive_utc());
    }

    #[test]
    fn empty_sequence() {
        check_defaults(copied(&[]).unwrap());
    }

    #[test]
    fn copied_first_element_and_nested_diagnostics() {
        for b in 0..=u8::MAX {
            let prefix = format!("invalid type: integer `{b}`, expected ");
            let ntli = format!("{prefix}tuple struct Ntli");
            for bytes in [&[b][..], &[b, 0x80, 0xff][..]] {
                assert_eq!(copied(bytes).err().unwrap().to_string(), ntli);
            }
            macro_rules! check {
                ($ty:ty, $expected:literal) => {
                    assert_eq!(
                        <$ty as Deserialize>::deserialize(U8Deserializer::<Error>::new(b))
                            .err()
                            .unwrap()
                            .to_string(),
                        format!("{prefix}{}", $expected)
                    )
                };
            }
            check!(Ntli, "tuple struct Ntli");
            check!(PositionMap, "struct PositionMap");
            check!(DailyScaledVlms, "tuple struct DailyScaledVlms");
            check!(Time, "tuple struct Time");
            check!(ScaledAndRawVlm, "struct ScaledAndRawVlm");
            check!(ScaledVlm, "tuple struct ScaledVlm");
        }
    }

    #[test]
    fn messagepack_bin_lengths() {
        for (marker, width) in [(0xc4u8, 1), (0xc5, 2), (0xc6, 4)] {
            let mut bin = vec![marker];
            bin.resize(1 + width, 0);
            check_defaults(rmp_serde::from_slice(&bin).unwrap());
            bin[width] = 1;
            for n in 0..=width + 1 {
                assert!(rmp_serde::from_slice::<PerpUserState>(&bin[..n]).is_err());
            }
            bin.push(255);
            assert_eq!(
                rmp_serde::from_slice::<PerpUserState>(&bin)
                    .err()
                    .unwrap()
                    .to_string(),
                "invalid type: integer `255`, expected tuple struct Ntli"
            );
        }
    }
}
