#![forbid(unsafe_code)]
pub mod l1_map;
pub mod slot;
pub mod trackers;

use serde::Serialize;
use std::hint::black_box;

pub fn emit<T: Serialize>() {
    use rmp_serde::encode::Error;
    black_box((|x: &T| rmp_serde::to_vec_named(x)) as fn(&T) -> Result<Vec<u8>, Error>);
    black_box((|x: &T| rmp_serde::to_vec(x)) as fn(&T) -> Result<Vec<u8>, Error>);
}

pub fn run_all() {
    trackers::run();
    slot::run();
}

#[cfg(test)]
mod tests {
    use super::l1_map::L1Map;
    use super::trackers::{FundingTracker, Ntl, Perp, SeqMap};
    use indexmap::IndexMap;
    use std::collections::{BTreeMap, BTreeSet, VecDeque};

    fn sample_tracker(large: bool) -> FundingTracker {
        let asset_to_premiums = if large {
            let mut m = BTreeMap::new();
            m.insert(Perp(1), vec![0.0001, -0.0002]);
            L1Map::Large(m)
        } else {
            let mut d = VecDeque::new();
            d.push_back((Perp(1), vec![0.0001, -0.0002]));
            L1Map::Small(d)
        };
        let mut override_impact_usd = IndexMap::new();
        override_impact_usd.insert(Perp(2), Ntl(6_000_000_000));
        let mut hl_only_perps = BTreeSet::new();
        hl_only_perps.insert(Perp(3));
        let mut mult = IndexMap::new();
        mult.insert(Perp(1), 1.5);
        let mut rate = IndexMap::new();
        rate.insert(Perp(1), 0.0000125);
        let mut clamp = IndexMap::new();
        clamp.insert(Perp(1), 0.0005);
        FundingTracker {
            asset_to_premiums,
            override_impact_usd: SeqMap(override_impact_usd),
            default_clamp: 0.0003,
            default_impact_usd: Ntl(6_000_000_000),
            hl_only_perps,
            use_binance_formula: false,
            perp_to_funding_multiplier: SeqMap(mult),
            perp_to_funding_interest_rate: SeqMap(rate),
            perp_to_funding_clamp: SeqMap(clamp),
        }
    }

    #[test]
    fn named_and_compact_encode_match_across_small_and_large_l1map() {
        let small = sample_tracker(false);
        let large = sample_tracker(true);
        let named_small = rmp_serde::to_vec_named(&small).unwrap();
        let named_large = rmp_serde::to_vec_named(&large).unwrap();
        assert_eq!(named_small, named_large);
        assert_eq!(named_small[0], 0x89); // fixmap(9)
        for key in [
            b"asset_to_premiums".as_slice(),
            b"override_impact_usd",
            b"default_clamp",
            b"default_impact_usd",
            b"hl_only_perps",
            b"use_binance_formula",
            b"perp_to_funding_multiplier",
            b"perp_to_funding_interest_rate",
            b"perp_to_funding_clamp",
        ] {
            assert!(
                named_small.windows(key.len()).any(|w| w == key),
                "missing field key {:?}",
                std::str::from_utf8(key)
            );
        }

        let compact_small = rmp_serde::to_vec(&small).unwrap();
        let compact_large = rmp_serde::to_vec(&large).unwrap();
        assert_eq!(compact_small, compact_large);
        assert_eq!(compact_small[0], 0x99); // fixarray(9)
    }
}
