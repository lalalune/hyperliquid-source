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

type V<const N: usize> = Vec<[u8; N]>;
type B = V<1>;

#[repr(C)]
pub struct Four(B, u64, B, u64, B, B);
#[repr(C)]
pub struct Wide([u64; 8], V<32>, V<40>, V<16>, V<16>);
#[repr(C)]
pub struct Five([u64; 2], Four, [u64; 4], B);
#[repr(C)]
pub struct Six(B, B, B, B, B, Option<B>);
#[repr(C)]
pub struct Triple(V<40>, V<16>, V<16>);
#[repr(C)]
pub struct Compact([u64; 4], B, B, B);
#[repr(C)]
pub struct Spaced([u64; 2], B, B, [u64; 2], B);

fn root<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut _));
}

#[no_mangle]
pub fn probes() {
    root::<Four>();
    root::<Wide>();
    root::<Five>();
    root::<Six>();
    root::<Triple>();
    root::<Compact>();
    root::<Spaced>();
}
