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
enum Map<const N: usize> {
    Tree(Tree),
    Ring(VecDeque<[u64; N]>),
}
#[repr(C)]
struct Pair(
    usize,
    std::mem::MaybeUninit<Tail>,
    std::mem::ManuallyDrop<Map<4>>,
);
struct Remaining<'a>(&'a mut std::mem::ManuallyDrop<Map<4>>);
impl Drop for Remaining<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { std::mem::ManuallyDrop::drop(self.0) }
    }
}
impl Drop for Pair {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let tag = 1usize << 63;
            if self.0 == tag {
                std::hint::cold_path();
                let g = Remaining(&mut self.2);
                self.1.assume_init_drop();
                std::mem::forget(g)
            } else if self.0 == tag + 1 {
                return;
            } else if self.0 != 0 {
                let p = (&raw mut self.1).cast::<NonNull<u8>>().read();
                std::alloc::dealloc(
                    p.as_ptr(),
                    Layout::array::<[u64; 3]>(self.0).unwrap_unchecked(),
                );
            }
            std::mem::ManuallyDrop::drop(&mut self.2);
        }
    }
}
fn main() {
    black_box(std::ptr::drop_in_place::<Pair> as *const ());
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
