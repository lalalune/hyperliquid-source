// SPDX-License-Identifier: MIT
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            std::hint::assert_unchecked(l.size() != 0);
            if l.align() <= 16 && l.align() <= l.size() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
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
    static A: SizedAlloc = SizedAlloc;
}
use std::mem::ManuallyDrop;
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicUsize, Ordering};
use std::sync::Arc;
#[repr(transparent)]
pub struct Body(NonNull<AtomicUsize>);
#[repr(transparent)]
pub struct Rows(NonNull<AtomicUsize>);
#[repr(transparent)]
pub struct Plain(NonNull<AtomicUsize>);
extern "C-unwind" {
    fn release_body(body: &mut Body);
}
extern "C" {
    fn release_rows(rows: &mut Rows);
    fn release_plain(plain: &mut Plain);
}
macro_rules! owner {
    ($ty:ty, $release:ident) => {
        impl Drop for $ty {
            #[inline(always)]
            fn drop(&mut self) {
                // First word of an ArcInner owns the strong count.
                if unsafe { self.0.as_ref() }.fetch_sub(1, Ordering::Release) == 1 {
                    fence(Ordering::Acquire);
                    unsafe { $release(self) }
                }
            }
        }
    };
}
owner!(Body, release_body);
owner!(Rows, release_rows);
owner!(Plain, release_plain);
pub enum Pair {
    Single(Plain),
    Both(Body, Option<Rows>),
}
#[repr(transparent)]
pub struct Frame(ManuallyDrop<Pair>);
impl Drop for Frame {
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}
#[repr(C)]
pub struct Row(usize, Option<Frame>, [usize; 2]);
#[repr(C)]
pub struct Owner(Box<[Row]>, [usize; 13]);
const _: () = assert!(std::mem::size_of::<Row>() == 48 && std::mem::size_of::<Owner>() == 120);
#[no_mangle]
pub fn release(x: Arc<Owner>) {
    drop(x)
}
