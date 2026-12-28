#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::hint::black_box;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Perp(pub usize);

#[derive(Clone, Copy, Debug, Default)]
pub struct Ntl(#[allow(dead_code)] pub u64);

#[derive(Clone, Debug)]
pub struct Bucket<K, V> {
    pub hash: u64,
    pub key: K,
    pub value: V,
}

#[derive(Clone, Debug)]
pub struct IndexMapCore<K, V> {
    pub entries: Vec<Bucket<K, V>>,
    pub indices: [usize; 4],
}

impl<K: Eq, V> IndexMapCore<K, V> {
    #[inline(never)]
    pub fn get_index_of(&self, hash: u64, key: &K) -> Option<usize> {
        black_box((self.entries.len(), self.indices[0], hash, key));
        self.entries
            .iter()
            .position(|b| b.hash == hash && b.key == *key)
    }
}

#[inline(never)]
pub fn hash_one_perp(hasher: RandomState, key: Perp) -> u64 {
    hasher.hash_one(key)
}

#[derive(Clone)]
pub struct IndexMap<K, V, S = RandomState> {
    pub core: IndexMapCore<K, V>,
    pub hash_builder: S,
}

impl<V> IndexMap<Perp, V, RandomState> {
    #[inline]
    pub fn get_index_of(&self, key: &Perp) -> Option<usize> {
        match self.core.entries.as_slice() {
            [] => None,
            [x] => (*key == x.key).then_some(0),
            _ => {
                let hash = hash_one_perp(self.hash_builder.clone(), *key);
                self.core.get_index_of(hash, key)
            }
        }
    }

    #[inline]
    pub fn get(&self, key: &Perp) -> Option<&V> {
        if let Some(i) = self.get_index_of(key) {
            Some(&self.core.entries[i].value)
        } else {
            None
        }
    }
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl L1Map<Perp, Vec<f64>> {
    #[inline]
    pub fn get(&self, key: &Perp) -> Option<&Vec<f64>> {
        match self {
            Self::Small(rows) => {
                let idx = binary_search_small(rows, key).ok()?;
                rows.get(idx).map(|(_, v)| v)
            }
            Self::Large(rows) => rows.get(key),
        }
    }
}

#[inline(never)]
pub fn binary_search_small(rows: &VecDeque<(Perp, Vec<f64>)>, key: &Perp) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}

#[inline]
pub fn clamp_safe(val: f64, lo: f64, hi: f64) -> f64 {
    if val.is_finite() && lo.is_finite() && hi.is_finite() {
        let min = if hi < lo { hi } else { lo };
        let max = if lo > hi { lo } else { hi };
        val.clamp(min, max)
    } else {
        val
    }
}

pub struct FundingTracker {
    #[allow(dead_code)]
    pub override_impact_usd: IndexMap<Perp, Ntl>,
    pub perp_to_funding_multiplier: IndexMap<Perp, f64>,
    pub perp_to_funding_interest_rate: IndexMap<Perp, f64>,
    pub perp_to_funding_clamp: IndexMap<Perp, f64>,
    pub asset_to_premiums: L1Map<Perp, Vec<f64>>,
    pub default_clamp: f64,
    #[allow(dead_code)]
    pub default_impact_usd: Ntl,
    #[allow(dead_code)]
    pub hl_only_perps: BTreeSet<Perp>,
    #[allow(dead_code)]
    pub use_binance_formula: bool,
}

impl FundingTracker {
    #[inline(never)]
    pub fn funding_rate(&self, asset: Perp) -> Option<f64> {
        let premiums = self.asset_to_premiums.get(&asset)?;
        if premiums.is_empty() {
            return None;
        }
        let avg_premium = premiums.iter().sum::<f64>() / (premiums.len() as f64);
        let interest_rate = self
            .perp_to_funding_interest_rate
            .get(&asset)
            .copied()
            .unwrap_or(0.0001);
        let clamp = *self
            .perp_to_funding_clamp
            .get(&asset)
            .unwrap_or(&self.default_clamp);
        let clamped_diff = clamp_safe(interest_rate - avg_premium, -clamp, clamp);
        let multiplier = self
            .perp_to_funding_multiplier
            .get(&asset)
            .copied()
            .unwrap_or(1.0);
        let rate = clamp_safe((avg_premium + clamped_diff) * multiplier, -0.04, 0.04);
        Some(rate / 8.0)
    }
}

fn empty_index_map<V>() -> IndexMap<Perp, V, RandomState> {
    IndexMap {
        core: IndexMapCore {
            entries: Vec::new(),
            indices: [0; 4],
        },
        hash_builder: RandomState::new(),
    }
}

fn main() {
    let ft = FundingTracker {
        override_impact_usd: empty_index_map(),
        perp_to_funding_multiplier: empty_index_map(),
        perp_to_funding_interest_rate: empty_index_map(),
        perp_to_funding_clamp: empty_index_map(),
        asset_to_premiums: L1Map::Small(VecDeque::new()),
        default_clamp: 0.0005,
        default_impact_usd: Ntl(6000),
        hl_only_perps: BTreeSet::new(),
        use_binance_formula: false,
    };
    let _ = black_box(black_box(&ft).funding_rate(black_box(Perp(0))));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map_from(pairs: &[(Perp, f64)]) -> IndexMap<Perp, f64, RandomState> {
        let hash_builder = RandomState::new();
        let entries = pairs
            .iter()
            .map(|&(key, value)| Bucket {
                hash: hash_one_perp(hash_builder.clone(), key),
                key,
                value,
            })
            .collect();
        IndexMap {
            core: IndexMapCore {
                entries,
                indices: [0; 4],
            },
            hash_builder,
        }
    }

    fn base_tracker(asset_to_premiums: L1Map<Perp, Vec<f64>>) -> FundingTracker {
        FundingTracker {
            override_impact_usd: empty_index_map(),
            perp_to_funding_multiplier: empty_index_map(),
            perp_to_funding_interest_rate: empty_index_map(),
            perp_to_funding_clamp: empty_index_map(),
            asset_to_premiums,
            default_clamp: 0.0005,
            default_impact_usd: Ntl(6000),
            hl_only_perps: BTreeSet::new(),
            use_binance_formula: false,
        }
    }

    #[test]
    fn empty_or_missing_returns_none() {
        let mut small = VecDeque::new();
        small.push_back((Perp(1), vec![]));
        let ft = base_tracker(L1Map::Small(small));
        assert_eq!(ft.funding_rate(Perp(0)), None);
        assert_eq!(ft.funding_rate(Perp(1)), None);

        let mut large = BTreeMap::new();
        large.insert(Perp(2), vec![]);
        let ft_large = base_tracker(L1Map::Large(large));
        assert_eq!(ft_large.funding_rate(Perp(2)), None);
        assert_eq!(ft_large.funding_rate(Perp(99)), None);
    }

    #[test]
    fn default_formula_and_clamping() {
        // avg_premium = 0.0002 -> interest(0.0001) - 0.0002 = -0.0001 (inside +-0.0005)
        // rate = (0.0002 + -0.0001) * 1.0 = 0.0001 -> hourly = 0.0001 / 8.0
        let mut small = VecDeque::new();
        small.push_back((Perp(0), vec![0.0001, 0.0003]));
        let ft = base_tracker(L1Map::Small(small));
        let r = ft.funding_rate(Perp(0)).unwrap();
        assert!((r - 0.0001 / 8.0).abs() < 1e-15);

        // Large premium clamped by +-0.04 cap
        let mut large = BTreeMap::new();
        large.insert(Perp(5), vec![0.10; 10]);
        let ft_cap = base_tracker(L1Map::Large(large));
        let r_cap = ft_cap.funding_rate(Perp(5)).unwrap();
        assert!((r_cap - 0.04 / 8.0).abs() < 1e-15);
    }

    #[test]
    fn custom_overrides_and_non_finite_guard() {
        let mut large = BTreeMap::new();
        large.insert(Perp(1), vec![0.002, 0.004]); // avg = 0.003
        large.insert(Perp(2), vec![f64::NAN]);
        let mut ft = base_tracker(L1Map::Large(large));
        ft.perp_to_funding_interest_rate = map_from(&[(Perp(0), 0.0002), (Perp(1), 0.001)]);
        ft.perp_to_funding_clamp = map_from(&[(Perp(1), -0.001)]); // negative clamp handled via min/max
        ft.perp_to_funding_multiplier = map_from(&[(Perp(1), 2.0), (Perp(3), 3.0)]);
        // diff = 0.001 - 0.003 = -0.002 -> clamped to -0.001
        // (0.003 + -0.001) * 2.0 = 0.004 -> hourly = 0.0005
        let r = ft.funding_rate(Perp(1)).unwrap();
        assert!((r - 0.0005).abs() < 1e-15);
        assert!(ft.funding_rate(Perp(2)).unwrap().is_nan());
    }
}
