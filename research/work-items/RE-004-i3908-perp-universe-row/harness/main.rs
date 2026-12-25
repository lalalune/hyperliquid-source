//! Keeps the function alive for the comparison build, and tests it.
use helpers::{dex::Dex, row::*};
use std::hint::black_box;

#[cfg(not(test))]
mod alloc {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    pub struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if layout.align() <= 16 && layout.align() <= layout.size() {
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { _rjem_mallocx(layout.size(), layout.align().trailing_zeros() as i32) }
            }
        }
        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { _rjem_sdallocx(ptr, layout.size(), 0) }
        }
    }
    #[global_allocator]
    static GLOBAL: Jemalloc = Jemalloc;
}

fn main() {
    black_box(universe_row as fn(_, _, &'static Dex) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use helpers::{dex::*, l1map::L1Map};
    use std::collections::BTreeMap;
    use std::num::{NonZeroI32, NonZeroU8};

    fn tiers(large: bool, leverages: &[u8]) -> Tiers {
        let rows = leverages.iter().enumerate().map(|(i, &l)| {
            (i as u64, Tier { upper: None, deduct: 0, leverage: NonZeroU8::new(l).unwrap() })
        });
        if large { L1Map::Large(rows.collect()) } else { L1Map::Small(rows.collect()) }
    }

    fn row(dex: &Dex, asset: u64, table: u32, margin: Mode) -> Row {
        universe_row(asset, Market { name: "ABC".into(), decimals: 5, table, margin }, dex)
    }

    #[test]
    fn rows() {
        let time = Time { date: NonZeroI32::new(7).unwrap(), secs: 8, frac: 9 };
        let set = |scale, growth, changed| Setting { fee: Fee { scale, growth }, changed };
        let falling: Vec<u8> = (1..=200).rev().collect();
        let dex = Dex {
            tables: BTreeMap::from([
                (1, tiers(false, &[40, 20])), (2, tiers(true, &falling)), (3, tiers(false, &[])), (4, tiers(true, &[])),
            ]),
            pad: [0; 108],
            settings: Settings { rows: BTreeMap::from([(10, set(2.5, Mode::A, Some(time))), (11, set(1.0, Mode::C, None))]), pad: [0; 39] },
            delisted: (0..100).map(|i| 3 * i).collect(),
        };
        let r = row(&dex, 10, 1, Mode::A);
        assert_eq!((r.name.as_str(), r.decimals, r.leverage.get(), r.table), ("ABC", 5, 40, 1));
        assert_eq!((r.isolated, r.delisted, r.margin), (false, false, Mode::A));
        assert_eq!((r.growth, r.changed, r.scale), (Mode::A, Some(time), Some(2.5)));
        let r = row(&dex, 11, 2, Mode::B);
        assert_eq!((r.leverage.get(), r.isolated, r.growth, r.changed, r.scale), (200, true, Mode::C, None, Some(1.0)));
        let r = row(&dex, 12, 3, Mode::C);
        assert_eq!((r.leverage.get(), r.isolated, r.delisted), (3, true, true), "no tier, delisted");
        assert_eq!((r.growth, r.changed, r.scale), (Mode::B, None, None), "no setting");
        assert_eq!(row(&dex, 298, 4, Mode::A).leverage.get(), 3);
        assert!(row(&dex, 297, 4, Mode::A).delisted && !row(&dex, 300, 4, Mode::A).delisted);
    }
}
