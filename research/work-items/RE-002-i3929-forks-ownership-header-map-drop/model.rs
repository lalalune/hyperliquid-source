// SPDX-License-Identifier: MIT
// Independent ownership adapter; HeaderName/HeaderValue use existing licensed http.
#![allow(dead_code)]
use http::header::{HeaderName, HeaderValue};
use std::{
    alloc::{GlobalAlloc, Layout},
    mem::ManuallyDrop,
};
struct Alloc;
unsafe extern "C" {
    fn malloc(n: usize) -> *mut u8;
    fn mallocx(n: usize, flags: i32) -> *mut u8;
    fn sdallocx(p: *mut u8, n: usize, f: i32);
}
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() <= 16 && l.align() <= l.size() {
            malloc(l.size())
        } else {
            mallocx(l.size(), l.align().trailing_zeros() as i32)
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        sdallocx(
            p,
            l.size(),
            if l.align() > 16 || l.align() > l.size() {
                l.align().trailing_zeros() as i32
            } else {
                0
            },
        )
    }
}
#[global_allocator]
static ALLOC: Alloc = Alloc;
struct Links {
    next: usize,
    tail: usize,
}
pub struct Bucket {
    hash: u16,
    key: HeaderName,
    value: HeaderValue,
    links: Option<Links>,
}
enum Link {
    Entry(usize),
    Extra(usize),
}
struct Extra {
    value: HeaderValue,
    prev: Link,
    next: Link,
}
#[repr(C)]
struct Raw {
    capacity: usize,
    ptr: *mut Bucket,
}
impl Drop for Raw {
    #[inline(always)]
    fn drop(&mut self) {
        if self.capacity != 0 {
            unsafe {
                if self.capacity > isize::MAX as usize / std::mem::size_of::<Bucket>() {
                    std::hint::unreachable_unchecked()
                }
                std::alloc::dealloc(
                    self.ptr.cast(),
                    Layout::from_size_align_unchecked(
                        self.capacity.wrapping_mul(std::mem::size_of::<Bucket>()),
                        8,
                    ),
                )
            }
        }
    }
}
#[repr(C)]
struct Entries {
    raw: Raw,
    len: usize,
}
impl Drop for Entries {
    #[inline(always)]
    fn drop(&mut self) {
        entries_drop::<()>(self)
    }
}
#[inline(never)]
fn entries_drop<T>(v: &mut Entries) {
    unsafe { std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(v.raw.ptr, v.len)) }
}
#[cfg(not(negative))]
type Index = [u16; 2];
#[cfg(negative)]
type Index = [u16; 1];
// Physical layout observed in #115; danger/mask are untouched, not reconstructed.
#[repr(C)]
pub struct Map {
    danger: [usize; 3],
    entries: Entries,
    extra: Vec<Extra>,
    indices: ManuallyDrop<Box<[Index]>>,
    mask: u16,
}
impl Drop for Map {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(&mut self.indices) }
    }
}
#[no_mangle]
/// Requires a valid uniquely owned Map with initialized live entries, valid
/// Bytes vtables, len <= capacity, and allocations obeying Rust Layout bounds.
/// This comparison probe has no constructors and is never executed.
pub unsafe fn drop_map(p: *mut Map) {
    std::ptr::drop_in_place(p)
}
#[used]
static KEEP: fn(&mut Entries) = entries_drop::<()>;
