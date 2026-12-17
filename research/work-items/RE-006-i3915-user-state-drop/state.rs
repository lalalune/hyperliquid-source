//! RE-006 #3915. Representation probe for the state released after cancellation.
//! Allocator shim adapted from RE-006-i3915-book-user-sweep/book.rs (MIT).

#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                _rjem_malloc(layout.size())
            } else {
                _rjem_mallocx(layout.size(), flags(layout))
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            _rjem_sdallocx(p, layout.size(), flags(layout));
        }
    }
}
use std::collections::{BTreeMap, VecDeque};
pub enum Map {
    Small(VecDeque<(u64, Row)>),
    Tree(BTreeMap<u64, Row>),
}
// Stand-ins constrain stride and nontrivial drop. Inner payloads remain unknown.
pub struct Row(pub BTreeMap<u64, Vec<u64>>, pub [u64; 24]);
pub struct State(pub BTreeMap<u64, u64>, pub VecDeque<u64>, pub Map);
#[no_mangle]
pub fn destructor() -> unsafe fn(*mut State) {
    std::ptr::drop_in_place::<State>
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn offsets_and_strides() {
        assert_eq!(size_of::<State>(), 88);
        assert_eq!(offset_of!(State, 0), 0x40);
        assert_eq!(offset_of!(State, 1), 0);
        assert_eq!(offset_of!(State, 2), 0x20);
        assert_eq!(size_of::<(u64, Row)>(), 0xe0);
        assert_eq!(size_of::<([u8; 20], State)>(), 0x70);
    }

    #[test]
    fn empty_and_populated_variants() {
        for n in [0, 1, 24] {
            for tree in [false, true] {
                let rows = (0..n).map(|k| (k, Row(BTreeMap::from([(k, vec![k])]), [0; 24])));
                let map = if tree {
                    Map::Tree(rows.collect())
                } else {
                    Map::Small(rows.collect())
                };
                let s = State((0..n).map(|i| (i, i)).collect(), (0..n).collect(), map);
                let mut slot = std::mem::ManuallyDrop::new(s);
                // SAFETY: initialized, uniquely borrowed and dropped once.
                unsafe { destructor()(&mut *slot) }
            }
        }
    }
}
