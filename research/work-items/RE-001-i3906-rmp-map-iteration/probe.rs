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
#[repr(u8)]
pub enum Rmp {
    A(Owned),
    B(Owned),
    C,
    D,
    E,
    F(String),
    G(String),
    H,
    I,
}
pub struct Owned(std::mem::ManuallyDrop<std::io::Error>);
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { dispose(std::mem::ManuallyDrop::take(&mut self.0)) }
    }
}
#[inline(never)]
fn dispose(p: std::io::Error) {
    drop(p)
}
use std::collections::BTreeMap;
#[cfg(wide)]
type Value = [u64; 22];
#[cfg(not(wide))]
type Value = [u64; 4];
pub enum Map {
    List(Vec<(u64, Value)>, usize, usize),
    Tree(BTreeMap<u64, Value>),
}
#[cfg(shifted)]
#[repr(C)]
pub struct Input([usize; 3], Result<Map, Rmp>);
#[cfg(not(shifted))]
type Input = Result<Map, Rmp>;
#[no_mangle]
pub unsafe fn first(p: &mut Input) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub fn next(p: &mut std::collections::btree_map::IntoIter<u64, Value>) -> Option<(u64, Value)> {
    p.next()
}
