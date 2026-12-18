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
pub struct Outer<K, V>([usize; 2], usize, Field<K, V>);
type B = Outer<[u32; 1], [u64; 4]>;
#[inline(never)]
unsafe fn tree<K, V>(p: *mut BTreeMap<K, V>) {
    std::ptr::drop_in_place(p)
}
unsafe fn release<K, V>(p: &mut Outer<K, V>) {
    const H: usize = 1 << 63;
    match p.1 {
        0 => std::hint::cold_path(),
        0x8000000000000001 => std::hint::cold_path(),
        H => {
            std::hint::cold_path();
            tree(&mut *p.2.map)
        }
        _ => drop(Vec::from_raw_parts(p.2.ptr, 0, p.1)),
    }
}
#[no_mangle]
pub unsafe fn second(p: &mut B) {
    release(p)
}
