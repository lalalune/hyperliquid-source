//! 0x23446c0: every asset, first the perps of each dex, then the spot pairs.
#[cfg(not(test))]
mod jem;

use callee::{Asset, Universe};
use std::hint::black_box;

/// Stand-in for the type parameter that the collected iterator depends on.
pub trait Kind {
    const NUMBER: u64;
}
pub struct Main;
impl Kind for Main {
    const NUMBER: u64 = 3;
}

/// What a caller does with one asset. The node has four callers with the same shape; these are stand-ins.
pub trait Use {
    fn number(asset: Asset) -> u64;
}
macro_rules! uses {
    ($($name:ident $add:literal)*) => { $(
        pub struct $name;
        impl Use for $name {
            fn number(asset: Asset) -> u64 {
                let (Asset::Perp(number) | Asset::Spot(number)) = asset;
                black_box(number) + $add
            }
        }
    )* };
}
uses! { First 1 Second 2 Third 3 Fourth 4 }

fn assets<K: Kind>(universe: &Universe<K>) -> impl Iterator<Item = Asset> + use<'_, K> {
    universe.dexs.iter().flat_map(|dex| dex.numbers()).map(Asset::Perp).chain((0..universe.spots.len() as u64).map(Asset::Spot))
}

#[inline(never)]
pub fn visit<U: Use, K: Kind>(universe: &Universe<K>, out: &mut Vec<u64>) {
    let all: Vec<Asset> = assets(universe).collect();
    for asset in all {
        out.push(U::number(asset))
    }
}

/// Another user of vector growth. Context only, not node code: without it the element size of the collector
/// becomes a constant of the shared growth function.
#[inline(never)]
pub fn grow(bytes: &mut Vec<u8>, words: &mut Vec<u32>, more: usize) {
    bytes.reserve(more);
    words.reserve(more);
}

/// Out of line, so that the callers are compiled in this crate.
#[inline(never)]
pub fn keep() -> usize {
    black_box(grow as *const () as usize)
        ^ black_box(visit::<First, Main> as *const () as usize)
        ^ black_box(visit::<Second, Main> as *const () as usize)
        ^ black_box(visit::<Third, Main> as *const () as usize)
        ^ black_box(visit::<Fourth, Main> as *const () as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use callee::Dex;
    use std::marker::PhantomData;

    fn all(dexs: &[(u64, usize)], spots: usize) -> Vec<Asset> {
        let dexs = dexs.iter().map(|&(id, assets)| Dex::new(id, assets)).collect();
        assets(&Universe::<Main> { dexs, spots: vec![9; spots], kind: PhantomData }).collect()
    }

    #[test]
    fn perps_of_each_dex_come_before_the_spot_pairs() {
        use Asset::{Perp, Spot};
        assert_eq!(all(&[(0, 2), (1, 0), (3, 3)], 2), [Perp(0), Perp(1), Perp(30_000), Perp(30_001), Perp(30_002), Spot(0), Spot(1)]);
        assert_eq!(all(&[(0, 0), (2, 0)], 1), [Spot(0)]);
        assert_eq!(all(&[(2, 1)], 0), [Perp(20_000)]);
        assert_eq!(all(&[], 0), []);
    }

    #[test]
    fn callers_see_every_asset() {
        let universe = Universe::<Main> { dexs: vec![Dex::new(1, 9)], spots: vec![0; 3], kind: PhantomData };
        let mut out = vec![];
        visit::<Second, _>(&universe, &mut out);
        assert_eq!(out, [10_002, 10_003, 10_004, 10_005, 10_006, 10_007, 10_008, 10_009, 10_010, 2, 3, 4]);
    }

    #[test]
    #[should_panic]
    fn a_dex_number_that_does_not_fit() {
        all(&[(u64::MAX / 9_999, 1)], 0);
    }
}
