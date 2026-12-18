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
use std::collections::{BTreeMap, VecDeque};
#[repr(C)]
pub struct Payload([usize; 8]);
extern "Rust" {
    fn release(p: *mut Payload);
}
impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release(self) }
    }
}
#[repr(C)]
pub struct Row([usize; 4], Payload);
pub enum Map {
    Ring(VecDeque<Row>, usize),
    Tree(Tree),
}
#[repr(C)]
pub struct Outer(usize, Result<Map, Rmp>);
#[no_mangle]
pub unsafe fn first(p: &mut std::mem::MaybeUninit<Outer>) {
    let a = p.as_mut_ptr().cast::<usize>();
    let n = a.add(1).read();
    if n == (1 << 63) + 1 {
        std::ptr::drop_in_place(a.add(2).cast::<Rmp>())
    } else if n == 1 << 63 {
        std::ptr::drop_in_place(a.add(2).cast::<Tree>())
    } else {
        std::ptr::drop_in_place(a.add(1).cast::<VecDeque<Row>>())
    }
}
use std::mem::ManuallyDrop;
pub struct Tree(ManuallyDrop<BTreeMap<[usize; 4], Payload>>);
impl Drop for Tree {
    #[inline(always)]
    fn drop(&mut self) {
        let iter = unsafe { ManuallyDrop::take(&mut self.0) }.into_iter();
        consume(iter);
    }
}
#[inline(never)]
fn consume(p: std::collections::btree_map::IntoIter<[usize; 4], Payload>) {
    drop(p)
}
