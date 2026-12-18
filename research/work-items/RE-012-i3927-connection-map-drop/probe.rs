#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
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
}
use std::collections::BTreeMap;
#[repr(C)]
pub struct Value([usize; 21]);
extern "Rust" {
    fn free_row(p: *mut Value);
}
impl Drop for Value {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { free_row(self) }
    }
}
type Map = BTreeMap<usize, Value>;
use std::mem::{ManuallyDrop, MaybeUninit};
#[repr(C)]
struct Linear(Vec<MaybeUninit<(usize, Value)>>, usize);
type Row = (usize, Value);
struct Tail(*mut [Row]);
impl Drop for Tail {
    fn drop(&mut self) {
        unsafe { std::ptr::drop_in_place(self.0) }
    }
}
impl Drop for Linear {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            let head = self.0.len();
            let len = self.1;
            let cap = self.0.capacity();
            let base = self.0.as_mut_ptr().cast::<Row>();
            let first = len.min(cap.wrapping_sub(head));
            let tail = Tail(std::ptr::slice_from_raw_parts_mut(base, len - first));
            std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(base.add(head), first));
            drop(tail);
        }
    }
}
#[inline(never)]
unsafe fn tree(p: *mut Map) {
    std::ptr::drop_in_place(p)
}
#[repr(C)]
struct Tagged(usize, Map);
#[repr(C)]
union Field {
    cap: usize,
    linear: ManuallyDrop<Linear>,
    tree: ManuallyDrop<Tagged>,
}
#[repr(C)]
pub struct State([usize; 3], Field);
#[no_mangle]
pub unsafe fn second(p: &mut State) {
    if p.1.cap == 1 << 63 {
        tree(&mut (*p.1.tree).1)
    } else {
        ManuallyDrop::drop(&mut p.1.linear)
    }
}
