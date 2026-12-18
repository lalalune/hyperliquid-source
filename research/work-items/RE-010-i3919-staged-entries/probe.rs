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
use std::mem::{ManuallyDrop, MaybeUninit};
type Row = [u64; 4];
type Rows = Vec<Row>;
#[repr(u32)]
pub enum Kind {
    A,
    B,
    Empty,
}
#[repr(C)]
struct Slot(Kind, [u8; 36], MaybeUninit<Buffer>);
#[repr(C)]
struct Buffer {
    capacity: isize,
    ptr: *mut Row,
    len: usize,
}
impl Drop for Slot {
    #[inline(always)]
    fn drop(&mut self) {
        if !matches!(self.0, Kind::Empty) {
            // Invariant of this model: either active kind initializes Buffer.
            // Positive capacity denotes sole ownership of an allocation of that
            // many Rows from the global allocator. Rows have no drop glue.
            let b = unsafe { self.2.assume_init_ref() };
            if b.capacity > 0 {
                unsafe { drop(Vec::from_raw_parts(b.ptr, 0, b.capacity as usize)) };
            }
        }
    }
}
#[repr(C)]
pub struct Half(
    ManuallyDrop<Slot>,
    [u8; 72],
    ManuallyDrop<Option<Rows>>,
    [u8; 136],
);
impl Drop for Half {
    #[inline(always)]
    // Both fields are initialized. Their payloads only deallocate,
    // so neither drop unwinds. ManuallyDrop suppresses field drop glue.
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.2);
            ManuallyDrop::drop(&mut self.0)
        }
    }
}
#[repr(C)]
pub struct Entry([u64; 7], Half, Half);
const _: () = {
    assert!(size_of::<Entry>() == 648);
    assert!(size_of::<Half>() == 296);
    assert!(std::mem::offset_of!(Half, 2) == 136);
    assert!(std::mem::offset_of!(Slot, 2) == 40);
};
#[unsafe(no_mangle)]
pub fn expose() -> unsafe fn(*mut Entry) {
    std::ptr::drop_in_place::<Entry>
}
#[repr(C)]
pub struct Raw(*mut Entry, usize, usize);
#[no_mangle]
pub unsafe fn second(p: &mut Raw) {
    drop(Vec::from_raw_parts(p.0, p.1, p.2))
}
