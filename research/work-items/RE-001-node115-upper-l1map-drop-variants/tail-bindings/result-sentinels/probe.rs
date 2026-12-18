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

use std::collections::{BTreeMap, VecDeque};
pub struct Row([u64; 79]);
impl Drop for Row {
    #[inline(never)]
    fn drop(&mut self) {
        #[cfg(unwind)]
        if black_box(self.0[0]) == 7 {
            panic!()
        }
        #[cfg(not(unwind))]
        {
            black_box(self.0[0]);
        }
    }
}
#[repr(C)]
pub struct Entry([u64; 3], Vec<u64>);
pub enum Map {
    Queue(VecDeque<Entry>),
    Tree(BTreeMap<[u8; 20], Vec<u64>>),
}
#[repr(C)]
pub struct Child(Vec<Row>, Map);
pub enum Failure {
    Msg(String),
    A,
    B,
}
pub enum Wrap {
    Full(Result<Child, Failure>),
    A,
    #[cfg(not(single))]
    B,
    #[cfg(extra)]
    C,
}
fn root<T>() {
    black_box(drop_in_place::<T> as unsafe fn(*mut _));
}
#[no_mangle]
pub fn probes() {
    root::<Wrap>();
    root::<Child>();
}
