// MIT. Linux x86-64 #115 FundingTracker construction, RE-007 / #3920.
// Payload projections follow #115 PerpDex named serialization in
// src/node115-exchange-perp-dex-rmp. No captured code is linked.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;

use indexmap::IndexMap;
use l1_map::L1Map;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Perp(pub usize);
pub struct Ntl(pub u64);
// The empty state alone does not constrain every element type. See the
// named writer and drop witnesses in README.md.
type Premiums = L1Map<Perp, Vec<f64>>;
type Overrides = IndexMap<Perp, Ntl>;
type Settings = IndexMap<Perp, f64>;
type Selected = BTreeSet<Perp>;

pub struct FundingTracker {
    pub asset_to_premiums: Premiums,
    pub override_impact_usd: Overrides,
    pub default_clamp: f64,
    pub default_impact_usd: Ntl,
    pub hl_only_perps: Selected,
    pub use_binance_formula: bool,
    pub perp_to_funding_multiplier: Settings,
    pub perp_to_funding_interest_rate: Settings,
    pub perp_to_funding_clamp: Settings,
}

const _: () = {
    use std::mem::{align_of, offset_of};
    assert!(size_of::<FundingTracker>() == 0x170);
    assert!(align_of::<FundingTracker>() == 8);
    assert!(offset_of!(FundingTracker, override_impact_usd) == 0);
    assert!(offset_of!(FundingTracker, perp_to_funding_multiplier) == 0x48);
    assert!(offset_of!(FundingTracker, perp_to_funding_interest_rate) == 0x90);
    assert!(offset_of!(FundingTracker, perp_to_funding_clamp) == 0xd8);
    assert!(offset_of!(FundingTracker, asset_to_premiums) == 0x120);
    assert!(offset_of!(FundingTracker, default_clamp) == 0x140);
    assert!(offset_of!(FundingTracker, default_impact_usd) == 0x148);
    assert!(offset_of!(FundingTracker, hl_only_perps) == 0x150);
    assert!(offset_of!(FundingTracker, use_binance_formula) == 0x168);
};

#[unsafe(no_mangle)]
#[inline(never)]
pub fn funding_tracker() -> FundingTracker {
    FundingTracker {
        asset_to_premiums: Premiums::new(),
        override_impact_usd: Overrides::new(),
        default_clamp: 0.0003,
        default_impact_usd: Ntl(6_000_000_000),
        hl_only_perps: Selected::new(),
        use_binance_formula: false,
        perp_to_funding_multiplier: Settings::new(),
        perp_to_funding_interest_rate: Settings::new(),
        perp_to_funding_clamp: Settings::new(),
    }
}

// Keep the three cleanup shapes addressable. The selected-set iterator
// also needs its own user for the out-of-line dying_next call in Drop.
#[unsafe(no_mangle)]
static PREMIUMS: unsafe fn(*mut Premiums) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static SELECTED: unsafe fn(*mut Selected) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static OVERRIDES: unsafe fn(*mut Overrides) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static SETTINGS: unsafe fn(*mut Settings) = std::ptr::drop_in_place;

type Chosen = std::collections::btree_set::IntoIter<Perp>;
#[unsafe(no_mangle)]
static NEXT_SELECTED: fn(&mut Chosen) -> Option<Perp> = Chosen::next;

fn main() {
    std::hint::black_box(funding_tracker as fn() -> FundingTracker);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_initial(s: &FundingTracker) {
        assert!(matches!(&s.asset_to_premiums, L1Map::Small(q)
                          if q.is_empty() && q.capacity() == 0));
        assert!(s.override_impact_usd.is_empty());
        assert_eq!(s.override_impact_usd.capacity(), 0);
        for map in [
            &s.perp_to_funding_multiplier,
            &s.perp_to_funding_interest_rate,
            &s.perp_to_funding_clamp,
        ] {
            assert!(map.is_empty());
            assert_eq!(map.capacity(), 0);
        }
        assert_eq!(s.default_clamp.to_bits(), 0x3f33_a92a_3055_3261);
        assert_eq!(s.default_impact_usd.0, 0x1_65a0_bc00);
        assert!(s.hl_only_perps.is_empty());
        assert!(!s.use_binance_formula);
    }

    #[test]
    fn empty_headers_and_defaults() {
        check_initial(&funding_tracker());
    }

    #[test]
    fn independent_tables_and_instances_at_key_boundaries() {
        let mut a = funding_tracker();
        let b = funding_tracker();
        for k in [Perp(0), Perp(usize::MAX)] {
            assert!(a.override_impact_usd.insert(k, Ntl(0)).is_none());
            assert!(a.perp_to_funding_multiplier.insert(k, -1.0).is_none());
            assert!(a.hl_only_perps.insert(k));
        }
        assert!(a.perp_to_funding_interest_rate.is_empty());
        assert!(a.perp_to_funding_clamp.is_empty());
        check_initial(&b);
        check_initial(&funding_tracker());
    }
}
