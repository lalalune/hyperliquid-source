//! MIT. Adapted from the independently authored RE-010-i3919-exchange-l1map-from-rows probe.
//! Only layout equivalence is asserted for the two-word value.
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
}
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) }
    }
}
#[cfg(not(feature = "system-allocator"))]
#[global_allocator]
static A: Je = Je;

/// L1Map row builder shape for 0x4dbf780 (see the packet README); a stand-in mirroring the foundation
/// l1_map.rs enum and from_sorted_unique, which has no FromIterator impl yet.
pub mod l1x {
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
    impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
        fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
            Self::from_rows(iter.into_iter().collect())
        }
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn from_rows(mut rows: Vec<(K, V)>) -> Self {
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            rows.dedup_by(|a, b| {
                if a.0 == b.0 {
                    std::mem::swap(a, b);
                    true
                } else {
                    false
                }
            });
            Self::from_sorted_unique(rows)
        }
        #[inline]
        fn from_sorted_unique(rows: Vec<(K, V)>) -> Self {
            if rows.len() > 64 {
                Self::Large(rows.into_iter().collect())
            } else {
                let mut ring = VecDeque::from(rows);
                ring.shrink_to_fit();
                Self::Small(ring)
            }
        }
    }
    /// Instantiates the sort once upstream so the exchange copy reaches driftsort_main through the GOT.
    #[inline(never)]
    pub fn upstream_rows(v: Vec<(u64, (u64, u64))>) -> L1Map<u64, (u64, u64)> { L1Map::from_rows(v) }
}

#[cfg(test)]
mod tests;
