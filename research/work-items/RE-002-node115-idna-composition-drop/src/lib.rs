use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::ptr::drop_in_place;
struct SizedAlloc;
extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
unsafe impl GlobalAlloc for SizedAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        _rjem_mallocx(
            l.size(),
            if l.align() <= 16 && l.size() >= l.align() {
                0
            } else {
                l.align().trailing_zeros() as i32
            },
        )
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(
            p,
            l.size(),
            if l.align() <= 16 && l.size() >= l.align() {
                0
            } else {
                l.align().trailing_zeros() as i32
            },
        )
    }
}
#[global_allocator]
static A: SizedAlloc = SizedAlloc;

type Copied = std::iter::Copied<std::slice::Iter<'static, char>>;
type Comp<I> = icu_normalizer::Composition<'static, I>;
#[repr(C)]
pub struct WithWord<I: Iterator<Item = char>>(usize, Comp<I>);
fn root<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut _));
}
#[no_mangle]
pub fn probes() {
    root::<Comp<Copied>>();
    root::<WithWord<Copied>>();
}
