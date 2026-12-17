//! #115 open interest of one dex: the checked price times size sums 0x37c0fd0
//! and 0x37c1480, and their callers 0x44810d0 and 0x44883f0.
//! Names are inferred; unread ranges are only padding.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;

/// Flat rows are sorted by asset. Only the tests build one.
#[allow(dead_code)]
pub enum AssetMap<V> {
    Flat(VecDeque<(u64, V)>),
    Tree(BTreeMap<u64, V>),
}

impl<V> AssetMap<V> {
    #[inline(never)]
    pub fn search(rows: &VecDeque<(u64, V)>, key: &u64) -> Result<usize, usize> {
        rows.binary_search_by(|(asset, _)| asset.cmp(key))
    }

    #[inline(always)]
    fn get(&self, key: &u64) -> Option<&V> {
        match self {
            AssetMap::Tree(tree) => tree.get(key),
            AssetMap::Flat(rows) => {
                Self::search(rows, key).ok().and_then(|i| rows.get(i)).map(|(_, value)| value)
            }
        }
    }

    #[inline(always)]
    fn value(&self, key: u64) -> Option<V>
    where
        V: Copy,
    {
        self.get(&key).copied()
    }
}

#[repr(C)]
pub struct OracleRow {
    pub prefix: [u64; 4],
    pub mark: i64,
    pub suffix: [u64; 7],
}

#[repr(C)]
pub struct Caps {
    pub prefix: [u64; 6],
    pub assets: AssetMap<i64>,
}

/// One dex. Without `limits` the assets at their cap are stored.
#[repr(C)]
pub struct State {
    pub metas: Vec<[u64; 4]>,
    pub a: [u64; 7],
    pub dex: u64,
    pub b: [u64; 19],
    pub sizes: AssetMap<i64>,
    pub c: [u64; 7],
    pub oracle: Vec<OracleRow>,
    pub d: [u64; 67],
    pub limits: Option<Vec<u64>>,
    pub e: [u64; 8],
    pub capped: BTreeSet<u64>,
    pub f: [u64; 18],
    pub total_cap: i64,
    pub g: [u64; 4],
    pub caps: Box<Caps>,
}

/// A price with its asset, and a third word these functions do not read.
pub struct Cached(pub Option<(NonZeroU64, u64, u64)>);

impl State {
    #[inline(always)]
    fn assets(&self) -> impl Iterator<Item = u64> + '_ {
        (0..self.metas.len() as u64).map(|local| self.dex * 10_000 + local)
    }

    #[inline(always)]
    fn mark(&self, asset: &u64) -> &i64 {
        &self.oracle[(*asset % 10_000) as usize].mark
    }
}

impl Cached {
    #[inline(always)]
    fn get(&self, asset: u64) -> Option<i64> {
        match self.0 {
            Some((price, cached, _)) if asset == cached => Some(price.get() as i64),
            _ => None,
        }
    }
}

#[inline(always)]
fn checked(size: i64, price: i64) -> Option<i64> {
    if price < 0 {
        None
    } else {
        size.checked_mul(price)
    }
}

/// Prices from a map, else the mark. A negative price fails even where the
/// size is missing.
#[inline(always)]
fn mapped<'a>(state: &'a State, prices: &'a AssetMap<i64>) -> impl FnMut(u64) -> Option<i64> + 'a {
    move |asset| {
        let price = *prices.get(&asset).unwrap_or_else(|| state.mark(&asset));
        checked(state.sizes.value(asset).unwrap_or_default(), price)
    }
}

/// One cached price, else the mark. A missing size gives zero whatever the
/// price.
#[inline(always)]
fn cached<'a>(state: &'a State, prices: &'a Cached) -> impl FnMut(u64) -> Option<i64> + 'a {
    move |asset| {
        let price = prices.get(asset).unwrap_or_else(|| *state.mark(&asset));
        state.sizes.value(asset).map_or(Some(0), |size| checked(size, price))
    }
}

#[inline(always)]
fn step<'a>(notional: &'a mut impl FnMut(u64) -> Option<i64>) -> impl FnMut(i64, u64) -> Option<i64> + 'a {
    move |sum, asset| sum.checked_add(notional(asset)?)
}

/// `assets.map(notional)`, with the outer `try_fold` written out: the inner
/// one is the function compared.
struct Notionals<I, F> {
    assets: I,
    notional: F,
}

impl<I: Iterator<Item = u64>, F: FnMut(u64) -> Option<i64>> Notionals<I, F> {
    #[inline(always)]
    fn total(mut self) -> Option<i64> {
        self.assets.try_fold(0, step(&mut self.notional))
    }
}

#[inline(always)]
fn total<I: Iterator<Item = u64>>(assets: I, notional: impl FnMut(u64) -> Option<i64>) -> Option<i64> {
    Notionals { assets, notional }.total()
}

/// Nine tenths of a cap, rounded down.
#[inline(always)]
fn scaled(cap: i64) -> i64 {
    let cap = i64::try_from(cap as u64).unwrap();
    let x = cap as f64 * 0.9;
    let x = if !x.is_finite() {
        0.0
    } else if x > i64::MAX as f64 {
        i64::MAX as f64
    } else {
        x
    };
    x as i64
}

/// 0x44810d0.
#[inline(never)]
pub fn open_interest(state: &State, prices: AssetMap<i64>) -> Option<i64> {
    total(state.assets(), mapped(state, &prices))
}

/// 0x44883f0. A failed product or sum counts as at the cap.
#[inline(never)]
pub fn at_cap(state: &State, asset: u64) -> bool {
    if state.limits.is_none() {
        return state.capped.contains(&asset);
    }
    let total_cap = state.total_cap;
    if let Some(cap) = state.caps.assets.get(&asset).copied() {
        let price = *state.mark(&asset);
        let size = state.sizes.value(asset).unwrap_or_default();
        let Some(notional) = checked(size, price) else { return true };
        if notional > scaled(cap) {
            return true;
        }
    }
    let prices = Cached(None);
    total(state.assets(), cached(state, &prices)).map_or(true, |total| total > scaled(total_cap))
}

/// Taking the address of `try_fold` keeps its signature: the target passes
/// the closure by reference.
#[inline(always)]
fn opaque<I: Iterator, F: FnMut(i64, I::Item) -> Option<i64>>(mut iter: I, f: F) -> Option<i64> {
    let call: fn(&mut I, i64, F) -> Option<i64> = black_box(I::try_fold::<i64, F, Option<i64>>);
    call(&mut iter, 0, f)
}

/// Second users of the two folds, not compared.
#[inline(never)]
pub fn mapped_total(state: &State, prices: &AssetMap<i64>) -> Option<i64> {
    opaque(state.assets(), step(&mut mapped(state, prices)))
}

#[inline(never)]
pub fn cached_total(state: &State, prices: &Cached) -> Option<i64> {
    opaque(state.assets(), step(&mut cached(state, prices)))
}

/// A second user of the tree's node iterator, not compared.
#[inline(never)]
pub fn last(rows: BTreeMap<u64, i64>) -> Option<(u64, i64)> {
    rows.into_iter().last()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    const ASSET: u64 = 20_000;

    fn both(rows: &[(u64, i64)]) -> [AssetMap<i64>; 2] {
        let mut ring = VecDeque::with_capacity(rows.len());
        for &row in rows.iter().rev() {
            ring.push_front(row);
        }
        [AssetMap::Flat(ring), AssetMap::Tree(rows.iter().copied().collect())]
    }

    /// Dex 2 with no caps, once for each kind of size map.
    fn states(sizes: &[(u64, i64)], marks: &[i64]) -> [State; 2] {
        both(sizes).map(|sizes| State {
            metas: vec![[0; 4]; marks.len()],
            a: [0; 7],
            dex: 2,
            b: [0; 19],
            sizes,
            c: [0; 7],
            oracle: marks.iter().map(|&mark| OracleRow { prefix: [0; 4], mark, suffix: [0; 7] }).collect(),
            d: [0; 67],
            limits: Some(vec![]),
            e: [0; 8],
            capped: BTreeSet::new(),
            f: [0; 18],
            total_cap: i64::MAX,
            g: [0; 4],
            caps: Box::new(Caps { prefix: [0; 6], assets: AssetMap::Tree(BTreeMap::new()) }),
        })
    }

    fn price(price: u64, asset: u64) -> Cached {
        Cached(NonZeroU64::new(price).map(|price| (price, asset, 0)))
    }

    #[test]
    fn layout() {
        assert_eq!((offset_of!(State, dex), offset_of!(State, sizes)), (0x50, 0xf0));
        assert_eq!((offset_of!(State, oracle), offset_of!(State, limits)), (0x148, 0x378));
        assert_eq!((offset_of!(State, capped), offset_of!(State, total_cap)), (0x3d0, 0x478));
        assert_eq!((offset_of!(State, caps), offset_of!(Caps, assets)), (0x4a0, 0x30));
        assert_eq!((offset_of!(OracleRow, mark), size_of::<OracleRow>()), (0x20, 96));
        assert_eq!(size_of::<Cached>(), 24);
    }

    #[test]
    fn override_then_mark() {
        for state in states(&[(1, 99), (ASSET, 3), (ASSET + 2, -5)], &[10, 20, 30]) {
            for prices in both(&[(ASSET + 2, 7)]) {
                assert_eq!(mapped_total(&state, &prices), Some(30 - 35));
                assert_eq!(open_interest(&state, prices), Some(30 - 35));
            }
            assert_eq!(cached_total(&state, &price(7, ASSET + 2)), Some(30 - 35));
            assert_eq!(cached_total(&state, &price(7, 2)), Some(30 - 150));
            assert_eq!(cached_total(&state, &Cached(None)), Some(30 - 150));
        }
    }

    #[test]
    fn negative_price_differs_where_size_is_missing() {
        for state in states(&[(ASSET, 3)], &[10, -1]) {
            for prices in both(&[]) {
                assert_eq!(open_interest(&state, prices), None);
            }
            assert_eq!(cached_total(&state, &Cached(None)), Some(30));
            assert_eq!(cached_total(&state, &price(u64::MAX, ASSET)), None);
        }
    }

    #[test]
    fn overflow_is_none_and_at_cap() {
        for (sizes, marks) in [(&[(ASSET, i64::MAX)][..], &[2][..]),
                               (&[(ASSET, i64::MAX), (ASSET + 1, 1)], &[1, 1])] {
            for state in states(sizes, marks) {
                for prices in both(&[]) {
                    assert_eq!(open_interest(&state, prices), None);
                }
                assert!(at_cap(&state, ASSET));
            }
        }
    }

    #[test]
    fn caps_apply_above_nine_tenths() {
        for (size, over) in [(90, false), (91, true)] {
            for mut state in states(&[(ASSET, size)], &[1, 1]) {
                assert!(!at_cap(&state, ASSET));
                for assets in both(&[(ASSET, 100)]) {
                    state.caps.assets = assets;
                    assert_eq!(at_cap(&state, ASSET), over);
                    assert!(!at_cap(&state, ASSET + 1));
                }
                state.total_cap = 100;
                assert_eq!(at_cap(&state, ASSET + 1), over);
            }
        }
    }

    #[test]
    fn stored_assets_replace_the_caps() {
        for mut state in states(&[(ASSET, 1)], &[-1]) {
            assert!(at_cap(&state, ASSET));
            state.limits = None;
            assert!(!at_cap(&state, ASSET));
            state.capped.insert(ASSET);
            assert!(at_cap(&state, ASSET));
        }
    }

    #[test]
    #[should_panic(expected = "called `Result::unwrap()` on an `Err` value")]
    fn negative_total_cap_panics() {
        let [mut state, _] = states(&[], &[]);
        state.total_cap = -1;
        at_cap(&state, ASSET);
    }

    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn missing_mark_panics() {
        let [mut state, _] = states(&[], &[1]);
        state.oracle.clear();
        cached_total(&state, &Cached(None));
    }

    #[test]
    #[should_panic(expected = "multiply with overflow")]
    fn dex_overflow_panics() {
        let [mut state, _] = states(&[], &[1]);
        state.dex = u64::MAX;
        cached_total(&state, &Cached(None));
    }
}
