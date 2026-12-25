// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Action that sets the margin table of named perp assets (node #115, risk). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use base_l1map::L1Map;
use rules::*;
use std::hint::black_box;

pub struct AuxNoop;
#[repr(C)]
pub struct AuxLive(pub [u8; 0xb70]);
/// Exchange state: the perp dexes stand at +0x7c0 without and at +0x1330 with the live data.
#[repr(C)]
pub struct Exchange<A> { a: [u8; 0x7c0], aux: A, pub dexes: PerpDexes, z: [u8; 0x100] }

pub mod parse {
    use super::*;
    impl<A> Exchange<A> {
        /// Dex and asset of a coin name.
        pub fn perp(&self, coin: &Unval<String>) -> Result<(&PerpDex, usize), L1Err> {
            let name = coin.validate()?;
            let dex = self.dexes.by_symbol(name)?;
            let asset = asset_by_name(name, dex)?;
            Ok((dex, asset))
        }
    }
}
pub mod action {
    use super::*;
    impl<A> Exchange<A> {
        #[inline(never)]
        pub fn apply_margin_tables(&mut self, items: Vec<(usize, MarginTableId)>) {
            if black_box(1) == 2 { panic!("a") }
            black_box((self, &items));
        }
        #[inline(never)]
        pub fn set_margin_table_ids(&mut self, ids: L1Map<Unval<String>, MarginTableId>) -> Result<(), L1Err> {
            let mut items = Vec::new();
            for (coin, id) in ids {
                let (dex, asset) = self.perp(&coin)?;
                let id = dex.margin_table_id(id)?;
                items.push((asset, id));
            }
            self.apply_margin_tables(items);
            Ok(())
        }
    }
}

pub fn get<T>(x: usize) -> T {
    let mut v: Vec<T> = black_box(Vec::new());
    v.swap_remove(x)
}

fn main() {
    let n = std::env::args().count();
    black_box(collect_ids(n));
    black_box(find_char(&get::<String>(n), black_box('a')));
    let m: &mut Exchange<AuxNoop> = &mut get::<Vec<Exchange<AuxNoop>>>(n)[0];
    let l: &mut Exchange<AuxLive> = &mut get::<Vec<Exchange<AuxLive>>>(n)[0];
    let _ = black_box(m.set_margin_table_ids(get(n)));
    let _ = black_box(l.set_margin_table_ids(get(n)));
}
