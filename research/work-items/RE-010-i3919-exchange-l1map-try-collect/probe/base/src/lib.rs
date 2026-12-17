//! Foundation stand-ins (MIT): the seconds conversion from src/node115-base/src/cadence.rs
//! and a global allocator that forwards like tikv-jemallocator (sized free, flags 0
//! for small alignments). The jemalloc symbols stay unresolved; nothing is executed.
use std::time::Duration;
#[must_use]
#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let bounded = if !micros.is_finite() {
            0.0
        } else if micros < 0.0 || micros > u64::MAX as f64 {
            micros.clamp(0.0, u64::MAX as f64)
        } else {
            micros
        };
        Duration::from_micros(bounded as u64)
    })
}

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
#[global_allocator]
static A: Je = Je;

/// L1Map stand-in for RE-010-i3919-exchange-l1map-try-collect (see the packet README), mirroring the
/// foundation l1_map.rs enum and from_sorted_unique. from_rows is a non-inline generic, so the exchange
/// crate instantiates it locally (internal, no sret return); only the sort is shared from this crate.
pub mod l1x {
    use std::collections::{BTreeMap, VecDeque};
    pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
    impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
        fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
            Self::from_rows(iter.into_iter().collect())
        }
    }
    #[inline]
    pub fn sort_rows<K: Ord, V>(rows: &mut Vec<(K, V)>) {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline(never)]
        pub fn from_rows(mut rows: Vec<(K, V)>) -> Self {
            sort_rows(&mut rows);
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
    /// Instantiates the row sort once upstream so the exchange copy reaches driftsort_main through the GOT.
    #[inline(never)]
    pub fn upstream_rows(v: &mut Vec<(String, u64)>) { sort_rows(v) }
}
