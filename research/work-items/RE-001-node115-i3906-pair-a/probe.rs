// SPDX-License-Identifier: MIT
// Object-only allocator boundary reused from RE-001-i3906-btree-key-collector/probe.rs (MIT).
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            std::hint::assert_unchecked(l.size() != 0);
            if l.align() <= 16 && l.align() <= l.size() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.align() <= l.size() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}
use std::collections::{btree_map, BTreeMap};
#[derive(Copy, Clone)]
pub struct Rank(f64);
impl Rank {
    fn key(self) -> u64 {
        let w = self.0.to_bits();
        if w >> 63 != 0 {
            !w
        } else {
            w | (1 << 63)
        }
    }
}
impl PartialEq for Rank {
    fn eq(&self, b: &Self) -> bool {
        self.key() == b.key()
    }
}
impl Eq for Rank {}
impl Ord for Rank {
    fn cmp(&self, b: &Self) -> std::cmp::Ordering {
        self.key().cmp(&b.key())
    }
}
impl PartialOrd for Rank {
    fn partial_cmp(&self, b: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(b))
    }
}
// A layout witness for the observed word order and bytewise tie break.
type Pair = (Rank, [u8; 20]);
type Tree = BTreeMap<Pair, ()>;
#[no_mangle]
#[inline(never)]
pub fn fold(rows: std::vec::IntoIter<Pair>, dst: &mut Tree) {
    dst.extend(rows.map(|x| (x, ())));
}
#[no_mangle]
// Keep both methods addressable across codegen units.
pub fn single() -> fn(&mut Tree, Pair, ()) -> Option<()> {
    Tree::insert
}
#[no_mangle]
pub fn complete<'a>(
) -> fn(btree_map::VacantEntry<'a, Pair, ()>, ()) -> btree_map::OccupiedEntry<'a, Pair, ()> {
    btree_map::VacantEntry::insert_entry
}
