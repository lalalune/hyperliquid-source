// SPDX-License-Identifier: MIT
// Layout probe only. Never link or run. Ring and Io stand in for outlined calls.
#![allow(dead_code)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, btree_map::IntoIter};
use std::hint::black_box;

unsafe extern "C" {
    fn sdallocx(p: *mut u8, n: usize, flags: i32);
    fn mallocx(n: usize, flags: i32) -> *mut u8;
}
fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
struct Alloc;
// Compile only. Both external symbols refer to one allocator.
// mallocx and sdallocx take log2 alignment in the low flag bits.

unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { mallocx(l.size(), flags(l)) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l)) }
    }
}
#[global_allocator]
static A: Alloc = Alloc;

struct Ring<T>(Vec<std::mem::MaybeUninit<T>>, usize);
impl<T> Drop for Ring<T> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box((self.0.capacity(), self.0.len(), self.1, self.0.as_ptr()));
        if black_box(self.0.len()) == 0 {
            panic!()
        }
    }
}
enum Map<K, V> {
    Small(Ring<(K, V)>),
    Large(BTreeMap<K, V>),
}
struct Key([u8; 20], u64);
enum Inner<K, V> {
    Small(std::collections::VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
type V = (Inner<[u8; 32], [u64; 9]>, Inner<(), [u64; 9]>);
enum Status {
    Q(Key),
    N,
}
struct State {
    s: Status,
    m: Map<Key, V>,
}
struct Io(u64);
impl Drop for Io {
    fn drop(&mut self) {
        release(self.0)
    }
}
#[inline(never)]
fn release(x: u64) {
    black_box(x);
    if x == 0 {
        panic!()
    }
}
enum Code {
    Message(Box<str>),
    Io(Io),
    Other,
}
type Err = Box<(Code, usize, usize)>;
type Row = Result<([u8; 32], State), Err>;

const _: () = {
    assert!(size_of::<(Key, V)>() == 96);
    assert!(size_of::<IntoIter<Key, V>>() == 72);
    assert!(size_of::<(Code, usize, usize)>() == 40);
};
fn main() {
    black_box(std::ptr::drop_in_place::<V> as *const ());
    black_box(std::ptr::drop_in_place::<Row> as *const ());
    black_box(std::ptr::drop_in_place::<BTreeMap<Key, V>> as *const ());
    #[cfg(not(without_iter))]
    black_box(std::ptr::drop_in_place::<IntoIter<Key, V>> as *const ());
}
