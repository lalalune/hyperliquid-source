//! RE-006 #3915. Slot projection for the primary-only cancellation collector.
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
use std::collections::BTreeSet;
#[repr(C)]
pub struct Slot {
    pub tag: u32,
    pub pad: [u8; 188],
    pub skip: bool,
    pub gap: [u8; 47],
    pub id: u64,
    pub tail: [u8; 24],
}

#[no_mangle]
pub fn collect_selected(indices: &BTreeSet<usize>, slab: &Vec<Slot>) -> BTreeSet<u64> {
    indices
        .iter()
        .filter_map(|&i| slab.get(i).filter(|r| r.tag != 2 && !r.skip).map(|r| r.id))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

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
    fn layout_and_empty() {
        assert_eq!(size_of::<Slot>(), 0x110);
        assert_eq!(offset_of!(Slot, skip), 0xc0);
        assert_eq!(offset_of!(Slot, id), 0xf0);
        assert!(collect_selected(&BTreeSet::from([0, usize::MAX]), &vec![]).is_empty());
        assert!(collect_selected(&BTreeSet::new(), &vec![row(3, 0, false)]).is_empty());
    }

    #[test]
    fn skips_before_and_after_first_hit() {
        let slab = vec![
            row(100, 2, false),
            row(101, 0, true),
            row(0, 1, false),
            row(102, 2, false),
            row(103, 1, true),
            row(u64::MAX, 0, false),
        ];
        let indices = (0..=slab.len()).chain([usize::MAX]).collect();
        assert_eq!(
            collect_selected(&indices, &slab),
            BTreeSet::from([0, u64::MAX])
        );
    }

    #[test]
    fn growth_and_repeated_ids() {
        let slab = (0..32).rev().map(|i| row(i % 17, 0, false)).collect();
        assert_eq!(
            collect_selected(&(0..32).collect(), &slab),
            (0..17).collect()
        );
    }
}
