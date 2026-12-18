// MIT. Compile-only task ownership model. No allocator implementation is linked.
#![allow(dead_code)]
mod jobs;
use std::{
    alloc::{GlobalAlloc, Layout},
    any::Any,
    hint::black_box,
    sync::Arc,
    task::Waker,
};
struct Boundary;
extern "C" {
    fn _rjem_je_sdallocx(p: *mut u8, size: usize, flags: i32);
    fn _rjem_je_mallocx(n: usize, flags: i32) -> *mut u8;
}
unsafe impl GlobalAlloc for Boundary {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        _rjem_je_mallocx(l.size(), l.align().trailing_zeros() as i32)
    }
    #[inline(always)]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let shift = if l.align() > 16 || l.align() > l.size() {
            l.align().trailing_zeros() as i32
        } else {
            0
        };
        _rjem_je_sdallocx(p, l.size(), shift)
    }
}
#[global_allocator]
static ALLOC: Boundary = Boundary;
struct Hook;
impl Drop for Hook {
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
    }
}
#[repr(C)]
struct Failure(u64, Option<Box<dyn Any + Send>>);
// Models the niche count and alignment only. The output helper differs.
#[cfg(not(estimate))]
enum Output {
    Data(Vec<(Vec<[u8; 32]>, Box<dyn Any>)>, [u64; 16]),
    A,
    B,
    C,
    #[cfg(extra)]
    Extra,
}
// Layout-only variant model based on RE-005-node115-error-drop-glue Inner.
// Nested payloads stay opaque. Neither output destructor receives credit.
#[cfg(estimate)]
type Output = Result<u64, Api>;
#[cfg(estimate)]
enum Api {
    V0([u64; 9]),
    V1([u8; 3]),
    V2,
    V3(u64, Box<dyn Any>),
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15(u64, Box<dyn Any>),
    V16,
    V17,
    V18,
    V19,
    V20,
    V21(String),
    V22,
    V23,
    V24,
    V25,
    V26,
    V27(String),
    V28,
    V29(String),
    V30(String),
    V31(u64, String),
    V32,
    V33,
    V34(Option<String>, Option<Box<str>>, u64, u64),
    V35,
    V36(Box<dyn std::error::Error + Send + Sync>),
    #[cfg(extra)]
    Extra,
}
#[cfg(estimate)]
type Job = jobs::Estimate;
#[cfg(not(estimate))]
type Job = jobs::Work<true>;
#[repr(C)]
enum Stage {
    Running(Option<Job>),
    Finished(Result<Output, Failure>),
    Consumed,
}
#[repr(C, align(128))]
struct Cell {
    header: [usize; 4],
    core: Core,
    tail: Trailer,
}
#[repr(C)]
struct Core {
    scheduler: Option<Arc<Hook>>,
    id: [usize; 3],
    stage: Stage,
}
#[repr(C)]
struct Trailer {
    links: [usize; 2],
    #[cfg(extra)]
    link: usize,
    waker: Option<Waker>,
    hooks: Option<Arc<Hook>>,
}
#[inline(never)]
pub fn keep() {
    black_box(jobs::entry as fn(_, _));
    black_box(std::ptr::drop_in_place::<Job> as unsafe fn(_));
    #[cfg(estimate)]
    {
        black_box(jobs::retain as fn());
        black_box(std::ptr::drop_in_place::<Api> as unsafe fn(_));
    }
    #[cfg(not(estimate))]
    black_box(std::ptr::drop_in_place::<Output> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Stage> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Trailer> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Cell> as unsafe fn(_));
}
