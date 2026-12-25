//! Static comparison only. Emit drop glue without constructing native values.
#![allow(dead_code)]
use std::{
    ptr::NonNull,
    sync::atomic::{AtomicUsize, Ordering},
    task::Waker,
};
// Requires a live counted allocation with a leading strong count.
// The last-owner helper is external. No claim about the payload type.
// 0x5ce8588 reads the second word even on the last strong release.
#[repr(C)]
struct Shared(NonNull<AtomicUsize>, NonNull<usize>);
unsafe extern "Rust" {
    fn release_last(this: &mut Shared);
}
impl Drop for Shared {
    fn drop(&mut self) {
        if unsafe { self.0.as_ref() }.fetch_sub(1, Ordering::Release) == 1 {
            std::sync::atomic::fence(Ordering::Acquire);
            unsafe { release_last(self) }
        }
    }
}
#[path = "../src/child.rs"]
mod child;
// A nonzero word plus nullable dynamic payload fits the error arm.
struct Error {
    id: std::num::NonZeroU64,
    payload: Option<Box<dyn std::any::Any + Send>>,
}
// Only the first method and first pointer are observed.
#[repr(C)]
struct Methods {
    release: unsafe fn(NonNull<Object>),
}
#[repr(C)]
struct Object {
    methods: NonNull<Methods>,
}
struct Handle(NonNull<Object>);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let methods = self.0.as_ref().methods.as_ref();
            (methods.release)(self.0)
        }
    }
}
#[repr(C)]
enum Stage {
    Running(Option<child::Request>),
    Finished(Result<Option<Handle>, Error>),
    Consumed,
}
#[repr(C)]
struct Trailer {
    unknown: [usize; 2],
    waker: Option<Waker>,
    second: Option<Shared>,
}
#[repr(C, align(128))]
struct Task {
    header: [usize; 4],
    core: Core,
    trailer: Trailer,
}
#[repr(C)]
struct Core {
    first: Option<Shared>,
    unknown: usize,
    stage: Stage,
}
const _: () = {
    assert!(size_of::<Option<Shared>>() == 16);
    assert!(size_of::<Task>() == 256);
    assert!(std::mem::offset_of!(Task, trailer) == 96);
    assert!(std::mem::offset_of!(Core, stage) == 24);
    assert!(std::mem::offset_of!(Trailer, waker) == 16);
    assert!(std::mem::offset_of!(Trailer, second) == 32);
};
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Stage> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Task> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Trailer> as *const ());
}

fn flags(layout: std::alloc::Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}
struct Alloc;
unsafe extern "C" {
    fn _rjem_sdallocx(data: *mut u8, capacity: usize, flags: i32);
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
}
unsafe impl std::alloc::GlobalAlloc for Alloc {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        unsafe { _rjem_mallocx(layout.size(), flags(layout)) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}
#[global_allocator]
static A: Alloc = Alloc;
