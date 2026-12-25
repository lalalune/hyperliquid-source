#![allow(dead_code)]
use std::ptr::NonNull;
#[repr(C)]
pub struct Tree {
    root: Option<NonNull<u8>>,
    height: usize,
    len: usize,
}
#[derive(Clone, Copy)]
#[repr(u64)]
enum End {
    Empty,
    Full {
        slot: usize,
        node: NonNull<u8>,
        height: usize,
    },
}
#[repr(C)]
struct Drain {
    front: End,
    back: End,
    left: usize,
}
#[repr(C)]
struct Step {
    node: *mut u8,
    height: usize,
    slot: usize,
}
extern "C-unwind" {
    fn next_entry(d: &mut Drain) -> Step;
}
#[inline(never)]
fn dying_next(d: &mut Drain) -> Step {
    unsafe { next_entry(d) }
}
impl Drop for Tree {
    #[inline(always)]
    fn drop(&mut self) {
        let mut iter = match self.root {
            None => Drain {
                front: End::Empty,
                back: End::Empty,
                left: 0,
            },
            Some(node) => {
                let edge = End::Full {
                    node,
                    height: self.height,
                    slot: 0,
                };
                Drain {
                    front: edge,
                    back: edge,
                    left: self.len,
                }
            }
        };
        while !dying_next(&mut iter).node.is_null() {}
    }
}
use std::collections::VecDeque;
use std::hint::black_box;
enum Map<T> {
    Ring(VecDeque<T>),
    Tree(Tree),
}
enum Other<T> {
    Ring(VecDeque<T>),
    Tree(Tail),
}
#[repr(C)]
struct PairA(Map<[u64; 4]>, Option<Tail>);
#[repr(C)]
struct PairB(Map<[u64; 13]>, Other<[u64; 9]>);
#[repr(C)]
struct PairC([u64; 4], Map<[u64; 4]>, Other<[u8; 20]>);
#[repr(C)]
struct PairD(VecDeque<[u64; 4]>, Map<[u64; 4]>);
fn main() {
    black_box(std::ptr::drop_in_place::<PairA> as *const ());
    black_box(std::ptr::drop_in_place::<PairB> as *const ());
    black_box(std::ptr::drop_in_place::<PairC> as *const ());
    black_box(std::ptr::drop_in_place::<PairD> as *const ());
}
use std::alloc::{GlobalAlloc, Layout};
extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        malloc(l.size())
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        std::hint::assert_unchecked(!p.is_null() && l.size() != 0);
        sdallocx(
            p,
            l.size(),
            if l.align() <= 16 && l.align() <= l.size() {
                0
            } else {
                l.align().trailing_zeros() as i32
            },
        )
    }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;
#[repr(C)]
struct Tail([usize; 3]);
extern "C-unwind" {
    fn tail_drop(p: *mut usize);
}
impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { tail_drop(self.0.as_mut_ptr()) }
    }
}
