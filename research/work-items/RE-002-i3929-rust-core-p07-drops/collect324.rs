#![allow(dead_code, improper_ctypes, improper_ctypes_definitions)]
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
extern "C" {
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn _rjem_malloc(size: usize) -> *mut u8;
}
extern "C-unwind" { fn opaque(kind: usize, ptr: *mut u8); }
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { _rjem_malloc(l.size()) }
    #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let flags = if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 };
        _rjem_sdallocx(p, l.size(), flags)
    }
}
#[global_allocator] static A: Jemalloc = Jemalloc;
#[inline(never)] pub fn keep<T: ?Sized>(f: unsafe fn(*mut T)) { black_box(f); }

/// 0x50f9f80 and 0x50faf90 (324 B each, callers 0x53c3901 and 0x53c3cd1): core::iter::try_process for
/// iter.collect::<Result<L1Map<K, V>, Error>>(), with 16-byte (K, V) rows. Observed in #115: the GenericShunt holds a
/// 0x50-byte iterator and a pointer to the residual; the residual's "no error" value is the 16-bit tag 0x1a2 of a
/// 112-byte, 16-aligned error (the same Error as RE-010-node115-selection-collectors, whose stand-in is reused here);
/// L1Map::from_iter is inlined as collect-into-Vec (0x5b9f8a0, 0x5b9e440) followed by an out-of-line Vec -> L1Map
/// builder (0x4dbfbb0, 439 B: small-sort, then deque or tree); on error the partial map is dropped (Large: tree drop
/// 0x524d1a0, Small: one sdallocx of cap * 16). The iterator, the row types and the builder body are layout stand-ins;
/// only the call boundaries and sizes are taken from #115.
pub mod t50f9f80 {
    use std::collections::{BTreeMap, VecDeque};
    #[repr(u16)]
    pub enum Error {
        Other([u128; 6]),
        Texts(Vec<String>) = 1,
        Table(BTreeMap<u64, String>) = 2,
        Boxed(Box<String>, String) = 3,
        Last = 0x1a1,
    }
    pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline(never)]
        pub fn from_vec(mut vec: Vec<(K, V)>) -> Self {
            vec.sort_by(|a, b| a.0.cmp(&b.0));
            if vec.len() > 64 { Self::Large(vec.into_iter().collect()) } else { Self::Small(VecDeque::from(vec)) }
        }
    }
    impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
        fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self { Self::from_vec(iter.into_iter().collect()) }
    }
    unsafe extern "Rust" { fn row(at: &[u64; 7], ctx: &(u64, u64)) -> Result<(u64, u64), Error>; }
    pub struct It<'a> { rows: std::slice::Iter<'a, [u64; 7]>, ctx: (u64, u64), pad: [u64; 6] }
    impl<'a> Iterator for It<'a> {
        type Item = Result<(u64, u64), Error>;
        #[inline(never)]
        fn next(&mut self) -> Option<Self::Item> { let r = self.rows.next()?; Some(unsafe { row(r, &self.ctx) }) }
    }
    #[inline(never)]
    pub fn select(it: It<'_>) -> Result<L1Map<u64, u64>, Error> { it.collect() }
    /// A second collect of the same rows into a plain Vec, so that the Vec collect stays shared.
    #[inline(never)]
    pub fn select_vec(it: It<'_>) -> Result<Vec<(u64, u64)>, Error> { it.collect() }
    pub fn run() { super::black_box((select as *const (), select_vec as *const ())); }
}

fn main() {
    t50f9f80::run();
}
