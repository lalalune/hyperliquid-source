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
use std::mem::ManuallyDrop;
#[repr(C)]
union Field<K, V> {
    ptr: *mut (K, V),
    map: ManuallyDrop<BTreeMap<K, V>>,
}
#[repr(C)]
pub struct Outer<K, V>(
    ManuallyDrop<Vec<[usize; 2]>>,
    ManuallyDrop<Vec<[usize; 2]>>,
    usize,
    Field<K, V>,
);
type B = Outer<[u32; 4], [u32; 4]>;
#[inline(never)]
unsafe fn tree<K, V>(p: *mut BTreeMap<K, V>) {
    std::ptr::drop_in_place(p)
}
unsafe fn release<K, V>(p: &mut Outer<K, V>) {
    const H: usize = 1 << 63;
    match p.2 {
        0 => (),
        0x8000000000000001 => (),
        H => tree(&mut *p.3.map),
        _ => drop(Vec::from_raw_parts(p.3.ptr, 0, p.2)),
    }
}
#[no_mangle]
pub unsafe fn second(p: &mut B) {
    ManuallyDrop::drop(&mut p.0);
    ManuallyDrop::drop(&mut p.1);
    release(p)
}
impl<K, V> Drop for Outer<K, V> {
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.0);
            ManuallyDrop::drop(&mut self.1);
            release(self)
        }
    }
}
pub enum Bigger {
    List(Vec<[u64; 11]>, usize),
    Tree(BTreeMap<u64, [u64; 10]>),
}
#[repr(C)]
pub struct Parent(B, ManuallyDrop<Bigger>);
impl Drop for Parent {
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(&mut self.1) }
    }
}
#[no_mangle]
pub unsafe fn parent(p: &mut Parent) {
    std::ptr::drop_in_place(p)
}
#[no_mangle]
pub unsafe fn large(p: &mut BTreeMap<u64, [u64; 10]>) {
    std::ptr::drop_in_place(p)
}
