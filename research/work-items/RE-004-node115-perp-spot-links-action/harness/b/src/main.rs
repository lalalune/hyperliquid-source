// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Action that links named perp assets to the spot pair of a named token (node #115, exchange). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use base_l1map::L1Map;
use rules::*;
use std::hint::black_box;

pub struct AuxNoop;
#[repr(C)]
pub struct AuxLive(pub [u8; 0xb70]);
/// Exchange state: the spot metadata at +0x90, the perp dexes at +0x7c0 without and at +0x1330 with the live data.
#[repr(C)]
pub struct Exchange<A> { a: [u64; 0x12], pub spot: SpotMeta, b: [u64; (0x7c0 - 0xc0) / 8], aux: A, pub dexes: PerpDexes, z: [u8; 0x100] }

pub type Names = Unval<L1Map<Unval<String>, Option<TokenName>>>;
pub type Links = L1Map<usize, Option<usize>>;

/// Which pair a token links to.
pub mod pairs {
    use super::*;
    pub trait UsdcPair {
        fn any_pair(&self, i: usize) -> Result<&Pair, L1Err>;
        fn usdc_pair(&self, token: usize) -> Result<usize, L1Err>;
    }
    impl UsdcPair for SpotMeta {
        /// Second user of the error's drop glue in this unit.
        #[inline(never)]
        fn any_pair(&self, i: usize) -> Result<&Pair, L1Err> { self.pairs.get(i).ok_or(L1Err::NoToken) }
        /// The pair of a token against token 0.
        fn usdc_pair(&self, token: usize) -> Result<usize, L1Err> {
            let spots = &self.tokens.get(token).unwrap().spots;
            let spot = spots.iter().copied().find(|&s| self.pairs[s].tokens[1] == 0).ok_or(L1Err::NoSpot)?;
            if self.special(spot) { return Err(L1Err::NoSpot) }
            Ok(spot)
        }
    }
}
/// The links of a perp dex.
pub mod dex_links {
    use super::*;
    pub trait ApplyLinks { fn apply_links(&mut self, diffs: Links); }
    impl ApplyLinks for PerpDex {
        fn apply_links(&mut self, diffs: Links) { apply(&mut self.meta, diffs) }
    }
    /// Stand-in for 0x38bbd70, which changes the map inside the part it gets.
    #[inline(never)]
    pub fn apply(meta: &mut DexMeta, diffs: Links) {
        if black_box(1) == 2 { panic!("a") }
        for row in diffs { black_box((&mut meta.links, row)); }
    }
}
pub mod action {
    use super::{dex_links::ApplyLinks, pairs::UsdcPair, *};
    impl<A> Exchange<A> {
        #[inline(never)]
        pub fn link_spots(&mut self, names: Names) -> Result<(), L1Err> {
            let dex = self.dexes.main_dex();
            let mut diffs = L1Map::default();
            let spots = &self.spot;
            for (coin, name) in names.validate()? {
                let asset = asset_by_name(coin.validate()?, dex)?;
                let name = checked_name(&name)?;
                let spot = name.map(|n| spots.usdc_pair(spots.token_by_name(n)?)).transpose()?;
                diffs.insert(asset, spot);
            }
            dex.apply_links(diffs);
            Ok(())
        }
    }
}

/// Second user of the tree steps of the difference map.
#[inline(never)]
pub fn walk_diffs(d: Links) { for row in d { black_box(row); } }
/// Second user of the drop of the owned rows.
#[inline(never)]
pub fn drop_rows(n: Names) { let mut it = n.0.into_iter(); black_box(it.next()); black_box(&mut it); }

pub fn get<T>(x: usize) -> T {
    let mut v: Vec<T> = black_box(Vec::new());
    v.swap_remove(x)
}
/// Called through a pointer, so that the function keeps its result pointer in rax.
fn call<A>(f: fn(&mut Exchange<A>, Names) -> Result<(), L1Err>, n: usize) {
    let state: &mut Exchange<A> = &mut get::<Vec<Exchange<A>>>(n)[0];
    black_box(black_box(f)(state, get(n))).ok();
}

fn main() {
    let n = std::env::args().count();
    call(Exchange::<AuxNoop>::link_spots, n);
    call(Exchange::<AuxLive>::link_spots, n);
    drop_rows(get(n));
    walk_diffs(get(n));
    use pairs::UsdcPair;
    let _ = black_box(get::<SpotMeta>(n).any_pair(n));
}
