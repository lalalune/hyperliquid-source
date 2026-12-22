// Allocator and row projections adapted from MIT RE-006-i3915-combined-ids.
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

// Standalone ID projections for the two book cancellation modes.
#[unsafe(no_mangle)]
pub fn eligible(state: &State, slots: &Vec<Slot>) -> BTreeSet<u64> {
    state
        .0
        .iter()
        .filter_map(|index| {
            let row = slots.get(*index)?;
            (row.tag != 2 && !row.skip).then_some(row.id)
        })
        .collect()
}

#[unsafe(no_mangle)]
pub fn combined(state: &State, slots: &Vec<Slot>) -> BTreeSet<u64> {
    let primary = state.0.iter().filter_map(|index| {
        let row = slots.get(*index)?;
        (row.tag != 2).then_some(row.id)
    });
    primary.chain(state.2.iter().map(|(key, _)| *key)).collect()
}

// Keep the shared u64 sort in a separate crate for the indirect large sort.
#[unsafe(no_mangle)]
pub fn sort_keys(ids: &mut [u64]) {
    keys::sort(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: u64, tag: u32, skip: bool) -> Slot {
        Slot {
            tag,
            pad: [0; 188],
            skip,
            gap: [0; 47],
            id,
            tail: [0; 24],
        }
    }

    #[test]
    fn cutoff_and_duplicates() {
        assert_eq!(std::mem::size_of::<Slot>(), 272);
        assert_eq!(std::mem::offset_of!(Slot, id), 240);
        assert_eq!(std::mem::offset_of!(Slot, skip), 192);
        assert_eq!(std::mem::size_of::<(u64, Row)>(), 224);
        for count in [0, 1, 2, 3, 19, 20, 21, 22, 99] {
            let rows = (0..count).rev().map(|i| row(i % 17, 1, false)).collect();
            let state = State(
                (0..count as usize).collect(),
                VecDeque::new(),
                Map::default(),
            );
            let expected: BTreeSet<_> = (0..count.min(17)).collect();
            assert_eq!(eligible(&state, &rows), expected);
            assert_eq!(combined(&state, &rows), expected);
        }
    }

    #[test]
    fn modes() {
        let slots = vec![row(8, 2, false), row(0, 1, true), row(u64::MAX, 0, false)];
        let extra = || Row(BTreeMap::new(), [0; 24]);
        for secondary in [
            Map::Small(VecDeque::from([(7, extra()), (0, extra())])),
            Map::Large(BTreeMap::from([(7, extra()), (0, extra())])),
        ] {
            let state = State([0, 1, 2, 3, usize::MAX].into(), VecDeque::new(), secondary);
            assert_eq!(eligible(&state, &slots), BTreeSet::from([u64::MAX]));
            assert_eq!(combined(&state, &slots), BTreeSet::from([0, 7, u64::MAX]));
        }
    }
}
