#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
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
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { _rjem_mallocx(layout.size(), flags(layout)) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            unsafe { _rjem_sdallocx(p, layout.size(), flags(layout)) };
        }
    }
}
use std::collections::{BTreeMap, VecDeque};
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
type Map = l1_map::L1Map<u64, Row>;
pub struct Row(pub BTreeMap<u64, Vec<u64>>, pub [u64; 24]);
pub struct State(pub BTreeSet<usize>, pub VecDeque<u64>, pub Map);

#[repr(C)]
pub struct Slot {
    pub tag: u32,
    pub pad: [u8; 188],
    pub skip: bool,
    pub gap: [u8; 47],
    pub id: u64,
    pub tail: [u8; 24],
}
use std::collections::BTreeSet;
struct Primary<'a>(std::collections::btree_set::Iter<'a, usize>);
impl<'a> Iterator for Primary<'a> {
    type Item = &'a usize;
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
#[unsafe(no_mangle)]
pub fn run(s: &State, slab: &Vec<Slot>) -> Vec<u64> {
    let a = Primary(s.0.iter()).filter_map(|&i| slab.get(i).filter(|r| r.tag != 2).map(|r| &r.id));
    a.map(|k| *k).chain(s.2.iter().map(|(k, _)| *k)).collect()
}

#[cfg(test)]
mod probe {
    use super::*;
    fn slot(id: u64, tag: u32, skip: bool) -> Slot {
        Slot {
            tag,
            pad: [0; 188],
            skip,
            gap: [0; 47],
            id,
            tail: [0; 24],
        }
    }
    fn row() -> Row {
        Row(BTreeMap::new(), [0; 24])
    }
    #[test]
    fn both_modes_keep_duplicates_and_primary_order() {
        assert_eq!(std::mem::size_of::<(u64, Row)>(), 224);
        assert_eq!(std::mem::size_of::<Slot>(), 272);
        let mut s = State(BTreeSet::new(), VecDeque::new(), Map::default());
        let v = vec![slot(9, 1, true), slot(5, 2, false), slot(0, 0, false)];
        assert!(run(&s, &v).is_empty());
        s.0.extend([0, 1, 2, 3, usize::MAX]);
        s.2 = Map::Small(VecDeque::from([(9, row()), (u64::MAX, row())]));
        assert_eq!(run(&s, &v), [9, 0, 9, u64::MAX]);
        s.2 = Map::Large(BTreeMap::from([(0, row()), (9, row()), (u64::MAX, row())]));
        assert_eq!(run(&s, &v), [9, 0, 0, 9, u64::MAX]);
        s.0.clear();
        assert_eq!(run(&s, &v), [0, 9, u64::MAX]);
    }
}
