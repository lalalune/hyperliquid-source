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

use std::mem::ManuallyDrop;
type Opt = Option<Vec<[u8; 32]>>;
#[repr(C)]
pub struct Tag(u32, [usize; 4], ManuallyDrop<Opt>);
impl Drop for Tag {
    fn drop(&mut self) {
        // The private payload is initialized for every active tag.
        if self.0 != 2 {
            #[cfg(checked)]
            if !self.2.as_ref().is_some_and(|v| v.capacity() != 0) {
                return;
            }
            // SAFETY: this is the sole destructor of the active field.
            unsafe {
                ManuallyDrop::drop(&mut self.2);
            }
        }
    }
}
type Records = Vec<[u8; 24]>;
#[repr(C)]
pub struct Rows(
    Tag,
    [usize; 13],
    ManuallyDrop<Records>,
    ManuallyDrop<Records>,
);
impl Drop for Rows {
    fn drop(&mut self) {
        // SAFETY: the two owned fields are initialized and dropped once here.
        unsafe {
            ManuallyDrop::drop(&mut self.2);
            ManuallyDrop::drop(&mut self.3);
        }
    }
}
#[repr(C)]
pub struct Late<const N: usize>([usize; N], Tag, [usize; 9], ManuallyDrop<Opt>, [usize; 10]);
impl<const N: usize> Drop for Late<N> {
    fn drop(&mut self) {
        // SAFETY: this is the only drop of the initialized trailing buffer.
        unsafe {
            ManuallyDrop::drop(&mut self.3);
        }
    }
}
const _: () = {
    assert!(std::mem::size_of::<Late<6>>() == 0x120);
    assert!(std::mem::offset_of!(Tag, 2) == 40);
    assert!(std::mem::offset_of!(Rows, 2) == 168);
    assert!(std::mem::offset_of!(Rows, 3) == 192);
    assert!(std::mem::offset_of!(Late<6>, 3) == 184);
    assert!(std::mem::offset_of!(Late<7>, 3) == 192);
};
fn root<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut _));
}
#[no_mangle]
pub fn probes() {
    root::<Rows>();
    root::<Late<6>>();
    root::<Late<7>>();
}
