//! Layout-equivalent drop glue probe for node #115 shape 659ffef6ae (12 copies, 228 B each).
//! Project-authored, MIT. The real type name is unknown; the probe reproduces its layout:
//! 64 plain bytes at 0x00, an IndexMap with 64-byte buckets that need no drop at 0x40
//! (entries Vec at 0x40, hashbrown 0.15.2 indices at 0x58, RandomState at 0x78) and an
//! Option<Vec> of 80-byte plain rows at 0x88, dropped before the map.
use indexmap::IndexMap;

extern crate ga;

#[repr(C)]
pub struct Inner {
    pub plain: [u64; 8],
    pub map: IndexMap<u64, [u64; 6]>,
}

pub struct Outer {
    pub rows: Option<Vec<[u64; 10]>>,
    pub inner: Inner,
}

#[inline(never)]
pub fn keep<T>() {
    std::hint::black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

#[no_mangle]
pub fn keep_all() {
    keep::<Outer>();
}
