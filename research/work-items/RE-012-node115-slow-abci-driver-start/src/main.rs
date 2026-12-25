//! Keeps the thread start of `slow_abci_start` (0x5a6cbc0) and holds a layout model of the drop of its closure (0x5a579d0): offsets,
//! drop order and landing pads are observed, names are ours. Kept, never run. MIT.
#![allow(dead_code)]
use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::marker::PhantomData;
use std::mem::forget;
use std::num::NonZeroUsize;
use std::ptr::{drop_in_place, NonNull};
use std::sync::atomic::{fence, AtomicUsize, Ordering};

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;
#[inline(always)]
fn flags(align: NonZeroUsize, size: usize) -> i32 {
    if align.get() <= 16 && align.get() <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(NonZeroUsize::new_unchecked(l.align()), l.size()) {
            0 => _rjem_malloc(l.size()),
            f => _rjem_mallocx(l.size(), f),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p, l.size(), flags(NonZeroUsize::new_unchecked(l.align()), l.size()))
    }
}

// Reference-counted handles whose slow release is an imported function.
#[repr(transparent)]
pub struct Shared<S: Slow>(NonNull<AtomicUsize>, PhantomData<S>);
pub trait Slow {
    unsafe fn slow(handle: *mut u8);
}
impl<S: Slow> Drop for Shared<S> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if (*self.0.as_ptr()).fetch_sub(1, Ordering::Release) == 1 {
                fence(Ordering::Acquire);
                S::slow(self as *mut Self as *mut u8)
            }
        }
    }
}
macro_rules! slow { ($($t:ident $f:ident;)*) => {$(
    extern "C-unwind" { fn $f(handle: *mut u8); }
    pub struct $t;
    impl Slow for $t { #[inline(always)] unsafe fn slow(handle: *mut u8) { $f(handle) } }
)*} }
slow! { SlotA slow_5a8c9f0; SlotC slow_5a8cdb0; SlotD slow_5a8ec60; }
// Release of the message counter, which has no landing pad: the call cannot unwind.
extern "C" {
    fn slow_5a8c0f0(handle: *mut u8);
}
pub struct SlotB;
impl Slow for SlotB {
    #[inline(always)]
    unsafe fn slow(handle: *mut u8) {
        slow_5a8c0f0(handle)
    }
}

// Field of type T at byte offset O of the owner. Locals of this type drop in reverse declaration order.
struct At<T, const O: usize>(*mut u8, PhantomData<T>);
impl<T, const O: usize> Drop for At<T, O> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { drop_in_place(self.0.add(O) as *mut T) }
    }
}
#[inline(always)]
fn at<T, const O: usize>(p: *mut u8) -> At<T, O> {
    At(p, PhantomData)
}

// Drops that #115 calls out of line. The tag keeps the bodies distinct.
extern "C-unwind" {
    fn ext_drop(p: *mut u8, tag: usize);
}
macro_rules! opaque { ($($f:ident $tag:expr;)*) => {$( #[inline(never)] fn $f(p: *mut u8) { unsafe { ext_drop(p, black_box($tag)) } } )*} }
opaque! { drop_request 1; drop_receiver 2; drop_receiver_glue 3; }
#[repr(C)]
pub struct Request([u64; 15]);
impl Drop for Request {
    #[inline(always)]
    fn drop(&mut self) {
        drop_request(self as *mut Self as *mut u8)
    }
}
/// Channel end with its own drop, then the counter.
#[repr(C)]
pub struct Receiver(u64, Shared<SlotB>);
impl Drop for Receiver {
    #[inline(always)]
    fn drop(&mut self) {
        drop_receiver(self as *mut Self as *mut u8)
    }
}
// The same drop glue, called out of line on the unwind path.
pub struct ReceiverOut;
impl Drop for ReceiverOut {
    #[inline(always)]
    fn drop(&mut self) {
        drop_receiver_glue(self as *mut Self as *mut u8)
    }
}

// Captures by offset: request 0, first state 0x78, receiver 0x80, third state 0xa0, second state 0xa8, flag 0xb0.
#[inline(never)]
pub unsafe fn drop_5a579d0(p: *mut u8) {
    let _b = at::<Shared<SlotD>, 0xa8>(p);
    let _c = at::<Shared<SlotC>, 0xa0>(p);
    let receiver = at::<ReceiverOut, 0x80>(p);
    {
        let _request = at::<Request, 0>(p);
        let _a = at::<Shared<SlotA>, 0x78>(p);
    }
    forget(receiver);
    drop_in_place(p.add(0x80) as *mut Receiver);
}

fn main() {
    slow_abci_start::keep();
    black_box(drop_5a579d0 as *const ());
}
