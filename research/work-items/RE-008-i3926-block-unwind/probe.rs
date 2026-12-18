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
use std::collections::{BTreeMap, VecDeque};

#[repr(C)]
pub struct Signature([u64; 8], u8);
pub enum Rows<V> {
    Small(VecDeque<([u8; 20], V)>),
    Tree(BTreeMap<[u8; 20], V>),
}
#[repr(C)]
pub struct Qc(Rows<Signature>, [u64; 5], [u8; 32]);
#[repr(C)]
pub struct Timeout(Qc, Rows<(u64, Signature)>, u64);
#[repr(C)]
pub struct Composite(Timeout, Option<Qc>);
pub enum Parent {
    Simple(Qc),
    Composite(Composite),
}

// Non-owning fields after the parent are opaque to the destructor.
#[repr(C)]
pub struct Block(Vec<[u8; 32]>, Parent, [u8; 104]);
#[inline(never)]
unsafe fn parent(p: *mut Parent) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn release(p: &mut Option<Block>) {
    if let Some(b) = p {
        std::hint::cold_path();
        std::ptr::drop_in_place(&mut b.0);
        parent(&mut b.1);
    }
}
