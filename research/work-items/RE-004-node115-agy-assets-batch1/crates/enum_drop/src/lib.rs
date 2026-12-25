// SPDX-License-Identifier: MIT
#![allow(dead_code, unused_variables)]
use std::collections::{BTreeMap, VecDeque};

#[cfg(not(test))]
mod alloc_shim {
    use std::alloc::{GlobalAlloc, Layout};

    extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    }

    pub struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if layout.align() <= 8 && layout.align() <= layout.size() {
                _rjem_malloc(layout.size())
            } else {
                _rjem_mallocx(layout.size(), 0)
            }
        }
        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            _rjem_sdallocx(ptr, layout.size(), 0);
        }
    }

    #[global_allocator]
    static A: Jemalloc = Jemalloc;
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[repr(u8)]
pub enum SubEnum8 {
    V0(std::io::Error) = 0,
    V1(std::io::Error) = 1,
    V2(u64) = 2,
    V3(u64) = 3,
    V4(u64) = 4,
    V5(String) = 5,
    V6(String) = 6,
    V7(u64) = 7,
}

pub enum Outer30177a0 {
    Niche(String, L1Map<u64, [u64; 4]>),
    Other(SubEnum8),
}

#[repr(C)]
pub struct Target30177a0 {
    pub head: u64,
    pub inner: Outer30177a0,
}

#[no_mangle]
pub unsafe fn drop_30177a0(p: *mut Target30177a0) {
    std::ptr::drop_in_place(p);
}

#[no_mangle]
pub fn keep_helpers_30177a0(
    mut it: std::collections::btree_map::IntoIter<u64, [u64; 4]>,
) -> Option<(u64, [u64; 4])> {
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    it.next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn drop_all_variants() {
        let mut small = VecDeque::new();
        small.push_back((1u64, [1, 2, 3, 4]));
        let mut large = BTreeMap::new();
        for i in 0..32u64 {
            large.insert(i, [i, i + 1, i + 2, i + 3]);
        }
        let cases = vec![
            Target30177a0 { head: 1, inner: Outer30177a0::Niche("small".to_string(), L1Map::Small(small)) },
            Target30177a0 { head: 2, inner: Outer30177a0::Niche("large".to_string(), L1Map::Large(large)) },
            Target30177a0 { head: 3, inner: Outer30177a0::Other(SubEnum8::V0(io::Error::new(io::ErrorKind::Other, "e0"))) },
            Target30177a0 { head: 4, inner: Outer30177a0::Other(SubEnum8::V1(io::Error::new(io::ErrorKind::NotFound, "e1"))) },
            Target30177a0 { head: 5, inner: Outer30177a0::Other(SubEnum8::V2(2)) },
            Target30177a0 { head: 6, inner: Outer30177a0::Other(SubEnum8::V3(3)) },
            Target30177a0 { head: 7, inner: Outer30177a0::Other(SubEnum8::V4(4)) },
            Target30177a0 { head: 8, inner: Outer30177a0::Other(SubEnum8::V5("v5".to_string())) },
            Target30177a0 { head: 9, inner: Outer30177a0::Other(SubEnum8::V6("v6".to_string())) },
            Target30177a0 { head: 10, inner: Outer30177a0::Other(SubEnum8::V7(7)) },
        ];
        for item in cases {
            let mut m = std::mem::ManuallyDrop::new(item);
            unsafe { drop_30177a0(&mut *m) };
        }
    }
}
