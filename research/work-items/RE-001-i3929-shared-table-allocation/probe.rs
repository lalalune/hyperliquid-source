#![allow(dead_code)]
#[repr(C)]
struct Item<const N: usize>([usize; N]);
extern "C-unwind" {
    fn finish(p: *mut usize);
}
impl<const N: usize> Drop for Item<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Hook(*const unsafe extern "C-unwind" fn(*mut Hook));
struct Exit(Option<std::ptr::NonNull<Hook>>);
impl Drop for Exit {
    fn drop(&mut self) {
        unsafe {
            if let Some(h) = self.0 {
                (*h.as_ref().0)(h.as_ptr())
            }
        }
    }
}
extern "C-unwind" {
    fn finalize(p: *mut u8);
    fn tail(p: *mut u8);
    fn resume(p: *mut u8);
}
#[inline(never)]
fn end(p: *mut u8) {
    unsafe { tail(p) }
}
#[inline(never)]
fn landing(p: *mut u8) {
    unsafe { resume(p) }
}
struct Guard<const N: usize>(*mut u8);
impl<const N: usize> Drop for Guard<N> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0;
            match N {
                32 => std::ptr::drop_in_place(p.add(N - 16).cast::<Vec<u8>>()),
                320 => finalize(p.add(N - 16)),
                360 | 1040 => std::ptr::drop_in_place(p.add(N - 16).cast::<Item<85>>()),
                56 => landing(p.add(N - 16)),
                _ => unreachable!(),
            }
        }
    }
}
#[repr(C)]
struct Shared([usize; 231]);
impl Drop for Shared {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0.as_mut_ptr().cast::<u8>();
            let last = Guard::<56>(p);
            let second = Guard::<1040>(p);
            let first = Guard::<360>(p);
            let part = Guard::<320>(p);
            let bytes = Guard::<32>(p);
            std::ptr::drop_in_place(p.add(0x6c0 - 16).cast::<Vec<u8>>());
            std::ptr::drop_in_place(p.add(0x6d8 - 16).cast::<Vec<u32>>());
            std::ptr::drop_in_place(p.add(0x728 - 16).cast::<Exit>());
            drop(bytes);
            drop(part);
            drop(first);
            drop(second);
            std::mem::forget(last);
            if p.add(0x138 - 16).cast::<u32>().read() != 1_000_000_000 {
                let n = p.add(0xf8 - 16).cast::<usize>().read();
                if n != 0 {
                    let buckets = n.wrapping_add(1);
                    let rows = buckets.unchecked_mul(48);
                    let size = rows.unchecked_add(n).wrapping_add(17);
                    if size != 0 {
                        let base = p.add(0xf0 - 16).cast::<*mut u8>().read().sub(rows);
                        sdallocx(base, size, if size < 16 { 4 } else { 0 });
                    }
                }
                end(p.add(48));
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<std::sync::Arc<Shared>> as *const ());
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
