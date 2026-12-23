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
use std::hint::black_box;
#[repr(C)]
struct Tagged {
    cap_or_tag: usize,
    payload: std::mem::MaybeUninit<Tree>,
}
impl Drop for Tagged {
    #[inline(always)]
    fn drop(&mut self) {
        let cap = self.cap_or_tag;
        let tree = 1usize << 63;
        unsafe {
            if cap == tree {
                std::hint::cold_path();
                self.payload.assume_init_drop();
            } else if cap != tree + 1 && cap != 0 {
                let p = (&raw mut self.payload).cast::<NonNull<u8>>().read();
                std::alloc::dealloc(
                    p.as_ptr(),
                    Layout::array::<[u64; 4]>(cap).unwrap_unchecked(),
                );
            }
        }
    }
}
#[repr(C)]
struct Groups(Vec<[u64; 2]>, Vec<[u64; 2]>, Tagged);
fn main() {
    black_box(std::ptr::drop_in_place::<Groups> as *const ());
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
