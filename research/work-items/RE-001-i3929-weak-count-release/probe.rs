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
struct Shared(u64, Map<4>);
#[repr(C)]
struct Inner {
    strong: usize,
    weak: std::sync::atomic::AtomicUsize,
    value: std::mem::ManuallyDrop<Shared>,
}
struct Token(NonNull<Inner>);
impl Drop for Token {
    #[inline(always)]
    fn drop(&mut self) {
        use std::sync::atomic::{fence, Ordering};
        unsafe {
            let p = self.0.as_ptr();
            if p.addr() != usize::MAX && (*p).weak.fetch_sub(1, Ordering::Release) == 1 {
                fence(Ordering::Acquire);
                std::alloc::dealloc(p.cast(), Layout::new::<Inner>());
            }
        }
    }
}
#[inline(never)]
fn release(p: &mut NonNull<Inner>) {
    let token = Token(*p);
    unsafe {
        std::mem::ManuallyDrop::drop(&mut (*p.as_ptr()).value);
    }
    drop(token)
}
fn main() {
    black_box(release as *const ());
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
