// SPDX-License-Identifier: MIT
#![allow(dead_code)]
use std::collections::BTreeMap;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(C)]
pub struct Key {
    pub day: i32,
    pub second: u32,
    pub fraction: u32,
}
pub type Value = Vec<[u8; 32]>;
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn malloc(n: usize) -> *mut u8;
        fn sdallocx(p: *mut u8, n: usize, flags: i32);
    }
    struct A;
    unsafe impl GlobalAlloc for A {
        #[inline(always)]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            if l.align() <= 16 {
                unsafe { malloc(l.size()) }
            } else {
                unsafe { std::alloc::System.alloc(l) }
            }
        }
        #[inline(always)]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            if l.align() <= 16 {
                unsafe { sdallocx(p, l.size(), 0) }
            } else {
                unsafe { std::alloc::System.dealloc(p, l) }
            }
        }
    }
    #[global_allocator]
    static GLOBAL: A = A;
}
#[no_mangle]
#[inline(never)]
pub fn split(m: &mut BTreeMap<Key, Value>, k: &Key) -> BTreeMap<Key, Value> {
    m.split_off(k)
}
#[cfg(build_context)]
#[no_mangle]
#[inline(never)]
pub fn remove(m: &mut BTreeMap<Key, Value>, k: &Key) -> Option<Value> {
    m.remove(k)
}
#[cfg(build_context)]
#[no_mangle]
#[inline(never)]
pub fn pop(m: &mut BTreeMap<Key, Value>) -> Option<(Key, Value)> {
    m.pop_first()
}
#[cfg(build_context)]
#[no_mangle]
#[inline(never)]
pub fn pop_back(m: &mut BTreeMap<Key, Value>) -> Option<(Key, Value)> {
    m.pop_last()
}
