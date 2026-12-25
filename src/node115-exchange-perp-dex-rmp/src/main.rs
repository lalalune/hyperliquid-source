#![forbid(unsafe_code)]
//! Clean-room model of the per-dex exchange state writer of Hyperliquid node 115:
//! PerpDex { books, funding_tracker, twap_tracker, perp_to_annotation } and the
//! FundingTracker it contains, serialized with rmp_serde to_vec_named (FallibleWriter).
//! Field order, field offsets and the skip of an empty perp_to_annotation come from the
//! node 115 body at 0x4200e90 (keys loaded from .rodata, field count 3 or 4, offsets
//! +0x18 / +0x188 / +0x1e0). Book, TwapTracker and Annotation contents are stand-ins
//! with the node 115 sizes (0x120, 0x58, map value); their writers are out-of-line calls.
use serde::{Serialize, Serializer};
use std::collections::BTreeSet;
use std::hint::black_box as keep;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod l1;
use l1::L1Map;
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Perp(pub usize);
#[derive(Serialize, Clone, Copy)]
pub struct Ntl(pub u64);
mod exch {
    use serde::{Serialize, Serializer};
    pub struct SeqMap<K, V>(pub indexmap::IndexMap<K, V>);
    impl<K: Serialize, V: Serialize> Serialize for SeqMap<K, V> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(&self.0)
        }
    }
}
use exch::SeqMap;
#[derive(Serialize)]
pub struct FundingTracker {
    pub asset_to_premiums: L1Map<Perp, Vec<f64>>,
    pub override_impact_usd: SeqMap<Perp, Ntl>,
    pub default_clamp: f64,
    pub default_impact_usd: Ntl,
    pub hl_only_perps: BTreeSet<Perp>,
    pub use_binance_formula: bool,
    pub perp_to_funding_multiplier: SeqMap<Perp, f64>,
    pub perp_to_funding_interest_rate: SeqMap<Perp, f64>,
    pub perp_to_funding_clamp: SeqMap<Perp, f64>,
}
#[derive(Serialize)]
pub struct Book { pub a: [u64; 32], pub b: [u64; 4] }
#[derive(Serialize)]
pub struct Books(pub Vec<Book>);
mod book {
    use super::*;
#[derive(Serialize)]
pub struct TwapTracker {
    pub running_heap: std::collections::BinaryHeap<u64>,
    pub user_to_id_to_state: L1Map<[u8; 20], L1Map<u64, [u64; 6]>>,
    pub user_to_id_to_waiting: L1Map<[u8; 20], L1Map<u64, [u64; 5]>>,
}
}
use book::TwapTracker;
#[derive(Serialize)]
pub struct Annotation {
    pub l: u64,
    pub c: String,
    pub d: String,
    // Node #115 0x3be1e64 skips the key and value only for the None niche.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    // #115 0x3be1cfe and 0x3be1ea2 count and emit k only for nonzero length.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub k: Vec<String>,
}
#[derive(Serialize)]
pub struct PerpDex {
    pub books: Books,
    pub funding_tracker: FundingTracker,
    pub twap_tracker: TwapTracker,
    #[serde(skip_serializing_if = "L1Map::is_empty")]
    pub perp_to_annotation: L1Map<Perp, Annotation>,
}
fn main() {
    // Build device: a second user of FundingTracker::serialize keeps it out of line,
    // as node 115 calls it (0x44da080) from 0x4200f87.
    keep(rmp_serde::to_vec_named::<FundingTracker> as *const ());
    keep(rmp_serde::to_vec_named::<PerpDex> as *const ());
}

#[cfg(test)]
mod tests {
    use super::Annotation;

    // Keep all neighboring stand-ins populated. Compare only the header and
    // the span between d and k, since their value codecs are out of scope.
    fn check_n(n: Option<&str>, named: bool, expected: &[u8]) {
        let value = Annotation {
            l: 1,
            c: "C".into(),
            d: "D".into(),
            n: n.map(str::to_owned),
            k: vec!["K".into()],
        };
        let bytes = if named {
            rmp_serde::to_vec_named(&value)
        } else {
            rmp_serde::to_vec(&value)
        }
        .unwrap();
        let (base_count, tail): (u8, &[u8]) = if named {
            (0x84, b"\xa1k\x91\xa1K")
        } else {
            (0x94, b"\x91\xa1K")
        };
        let end_of_d = bytes.windows(2).position(|w| w == b"\xa1D").unwrap() + 2;
        let span = bytes[end_of_d..].strip_suffix(tail).unwrap();
        println!("named={named} n={n:?} header={:02x} span={span:02x?}", bytes[0]);
        assert_eq!(bytes[0], base_count + u8::from(n.is_some()));
        assert_eq!(span, expected);
    }

    #[test]
    fn absent_named() {
        check_n(None, true, b"");
    }

    #[test]
    fn absent_compact() {
        check_n(None, false, b"");
    }

    #[test]
    fn present_even_when_empty() {
        check_n(Some(""), true, b"\xa1n\xa0");
        check_n(Some(""), false, b"\xa0");
        check_n(Some("é"), true, b"\xa1n\xa2\xc3\xa9");
        check_n(Some("é"), false, b"\xa2\xc3\xa9");
    }

    // Hold the four other fields present and isolate the bytes after "N".
    fn check_keys(keys: &[&str], named: bool, expected_count: u8, expected_tail: &[u8]) {
        let value = Annotation {
            l: 1,
            c: "C".into(),
            d: "D".into(),
            n: Some("N".into()),
            k: keys.iter().map(|s| (*s).to_owned()).collect(),
        };
        let bytes = if named {
            rmp_serde::to_vec_named(&value)
        } else {
            rmp_serde::to_vec(&value)
        }
        .unwrap();
        let start = bytes.windows(2).position(|w| w == b"\xa1N").unwrap() + 2;
        let tail = &bytes[start..];
        println!("named={named} len={} header={:02x} tail={tail:02x?}", keys.len(), bytes[0]);
        assert_eq!(bytes[0], expected_count);
        assert_eq!(tail, expected_tail);
    }

    #[test]
    fn empty_keys_omit_named_entry() {
        check_keys(&[], true, 0x84, b"");
    }

    #[test]
    fn empty_keys_omit_positional_slot() {
        check_keys(&[], false, 0x94, b"");
    }

    #[test]
    fn keys_keep_order_duplicates_and_empty_strings() {
        let keys = ["Z", "", "é", "Z"];
        check_keys(&keys, true, 0x85, b"\xa1k\x94\xa1Z\xa0\xa2\xc3\xa9\xa1Z");
        check_keys(&keys, false, 0x95, b"\x94\xa1Z\xa0\xa2\xc3\xa9\xa1Z");
    }

    #[test]
    fn keys_cross_fixarray_boundary() {
        for (len, header) in [(15, &b"\x9f"[..]), (16, &b"\xdc\x00\x10"[..])] {
            let strings = vec![0xa0; len];
            let keys = vec![""; len];
            check_keys(&keys, true, 0x85, &[&b"\xa1k"[..], header, &strings].concat());
            check_keys(&keys, false, 0x95, &[header, &strings].concat());
        }
    }
}
