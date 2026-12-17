//! Conversions between the ring and tree forms of a map with one row type.
//! rebuild.py replaces KEY and VAL with a layout stand-in and compiles each row type as its own crate.
use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l)) }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;

#[allow(dead_code)]
#[path = "L1_MAP"]
mod l1_map;
use l1_map::{Entry, L1Map};
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct B<const N: usize>([u8; N]);
#[derive(Clone, Copy)]
pub struct W<const N: usize>([u64; N]);
/// One byte, three ordered values.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum E3 {
    A,
    B,
    C,
}
/// Opaque value of N words. Its drop is a call that may unwind.
pub struct O<const N: usize>([u64; N]);
impl<const N: usize> Drop for O<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { opaque(self.0.as_mut_ptr()) }
    }
}
/// Opaque value of N words. Its drop is a call that cannot unwind.
pub struct Q<const N: usize>([u64; N]);
impl<const N: usize> Drop for Q<N> {
    #[inline(never)]
    fn drop(&mut self) {
        cquiet(self.0.as_mut_ptr())
    }
}
/// One field X at word offset A of a value, with Z words after it.
#[repr(C)]
pub struct P<const A: usize, X, const Z: usize>([u64; A], X, [u64; Z]);
unsafe extern "Rust" {
    fn opaque(p: *mut u64);
}
unsafe extern "C" {
    safe fn cquiet(p: *mut u64);
}
type K = KEY;
type V = VAL;

#[inline(never)]
pub fn record(m: &mut L1Map<K, V>, k: K, v: V) {
    if let Entry::Vacant(e) = m.entry(k) {
        e.insert(v);
    }
}
#[inline(never)]
pub fn promote(d: VecDeque<(K, V)>) -> BTreeMap<K, V> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn demote(d: BTreeMap<K, V>) -> VecDeque<(K, V)> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn tree_rows(d: BTreeMap<K, V>) -> Vec<(K, V)> {
    d.into_iter().collect()
}

// Other vector users, so the shared reserve helper keeps its size and alignment arguments.
#[inline(never)]
pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn other_words(d: &[u32]) -> Vec<u32> {
    d.iter().map(|x| x ^ 5).filter(|x| *x != 9).collect()
}

fn main() {
    use std::hint::black_box as b;
    b(record as fn(_, _, _));
    b(promote as fn(_) -> _);
    b(demote as fn(_) -> _);
    b(tree_rows as fn(_) -> _);
    b(other_tree as fn(_) -> _);
    b(other_words as fn(_) -> _);
}
