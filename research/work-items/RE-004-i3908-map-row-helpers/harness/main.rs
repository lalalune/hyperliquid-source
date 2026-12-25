//! Keeps the functions alive for the comparison build, and tests them.
use helpers::{others::*, overlay::*, pair_or::*};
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
    black_box(overlay_row as fn(&'static _, _) -> _);
    black_box(call_second_or as fn(_, _, &mut _));
    black_box(contains as fn(&_, &_, &_) -> _);
    black_box(local_index as fn(&_, &_) -> _);
    black_box(drop_two as fn(_, _));
    black_box(count as fn(_) -> _);
    black_box(walk as fn(_));
}

#[cfg(test)]
mod tests {
    use super::*;
    use helpers::l1map::L1Map;

    fn map<K: Ord + Copy, V>(large: bool, rows: Vec<(K, V)>) -> L1Map<K, V> {
        if large { L1Map::Large(rows.into_iter().collect()) } else { L1Map::Small(rows.into()) }
    }

    #[test]
    fn local_row_hides_the_base_row() {
        for (a, b) in [(false, false), (false, true), (true, false), (true, true)] {
            let base = map(b, (0..40).map(|i| (2 * i, Row([i; 22]))).collect());
            let local = map(a, (0..30).map(|i| (LocalId(3 * i), Row([1000 + i; 22]))).collect());
            let rows = Overlay { local, base: &base };
            assert_eq!(overlay_row(&rows, 6), Ok(&Row([1002; 22])), "in both");
            assert_eq!(overlay_row(&rows, 9), Ok(&Row([1003; 22])), "local only");
            assert_eq!(overlay_row(&rows, 8), Ok(&Row([4; 22])), "base only");
            assert_eq!(overlay_row(&rows, 7), Err(Error::Missing));
            assert_eq!(overlay_row(&rows, u64::MAX), Err(Error::Missing));
        }
        assert_eq!(Error::Missing as u8, 9);
    }

    fn keys(m: &Option<L1Map<u64, [u64; 3]>>) -> Option<Vec<u64>> {
        m.as_ref().map(|m| match m {
            L1Map::Small(ring) => ring.iter().map(|r| r.0).collect(),
            L1Map::Large(tree) => tree.keys().copied().collect(),
        })
    }

    #[test]
    fn second_part_or_default() {
        for large in [false, true] {
            let second = |from: u64| Some(map(large, (from..from + 30).map(|i| (i, [i; 3])).collect()));
            let first = || map(large, (0..30).map(|i| (i, [i; 2])).collect());
            let get = |found, default| {
                let mut out = None;
                call_second_or(found, default, &mut out);
                keys(&out)
            };
            assert_eq!(get(Some((first(), second(5))), second(90)), Some((5..35).collect()));
            assert_eq!(get(Some((first(), None)), second(90)), None, "a found pair without a second part");
            assert_eq!(get(None, second(90)), Some((90..120).collect()));
            assert_eq!(get(None, None), None);
        }
    }
}
