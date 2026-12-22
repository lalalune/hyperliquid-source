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
    fn next_entry(value: Drain) -> Step;
}
#[inline(never)]
fn dying_next<T>(out: &mut std::mem::MaybeUninit<Step>, d: &mut Drain) {
    out.write(unsafe { next_entry(std::ptr::read(d)) });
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
        loop {
            let mut out = std::mem::MaybeUninit::uninit();
            dying_next::<Step>(&mut out, &mut iter);
            if unsafe { out.assume_init() }.node.is_null() {
                break;
            }
        }
    }
}
use std::collections::VecDeque;
use std::hint::black_box;
use std::mem::ManuallyDrop as Hold;
enum Map<T> {
    Ring(Hold<VecDeque<T>>),
    Tree(Hold<Tree>),
}
impl<T> Drop for Map<T> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            match self {
                Map::Ring(x) => Hold::drop(x),
                Map::Tree(t) => {
                    std::hint::cold_path();
                    Hold::drop(t)
                }
            }
        }
    }
}
#[repr(C)]
struct PairA(Map<[u64; 4]>, Map<[u8; 20]>);
#[repr(C)]
struct PairB(u64, Map<[u64; 2]>, Map<[u64; 5]>);
#[repr(C)]
struct PairC([u64; 6], Map<[u64; 12]>, Map<[u64; 12]>);
fn main() {
    black_box(std::ptr::drop_in_place::<PairA> as *const ());
    black_box(std::ptr::drop_in_place::<PairB> as *const ());
    black_box(std::ptr::drop_in_place::<PairC> as *const ());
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
