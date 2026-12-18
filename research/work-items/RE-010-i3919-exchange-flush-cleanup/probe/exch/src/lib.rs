//! MIT. Static record destructor model for #115.
//! All padding is opaque. This probe never constructs a live record.
extern crate base;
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
pub struct Side<const PREFIX: usize>(
    [u64; PREFIX],
    ManuallyDrop<Slot>,
    [u8; 72],
    ManuallyDrop<Option<Rows>>,
    [u8; 80],
);
impl<const N: usize> Drop for Side<N> {
    #[inline(always)]
    fn drop(&mut self) {
        // Both members are initialized and release only non-panicking allocations.
        // This is their only destructor, in the order observed on both routes.
        unsafe {
            ManuallyDrop::drop(&mut self.3);
            ManuallyDrop::drop(&mut self.1);
        }
    }
}
#[unsafe(no_mangle)]
pub fn spot() -> unsafe fn(*mut [Side<7>]) {
    std::ptr::drop_in_place::<[Side<7>]>
}
#[unsafe(no_mangle)]
pub fn perp() -> unsafe fn(*mut [Side<6>]) {
    std::ptr::drop_in_place::<[Side<6>]>
}
#[repr(C)]
pub struct Node(String, String, Vec<Node>, String, [u64; 9]);
#[repr(C)]
pub struct Payload(Node, Option<Rows>);
#[repr(C)]
pub struct Shifted(Node, Option<Rows>);
pub enum Data {
    Shift(u64, Shifted),
    Plain(Payload, [u64; 2]),
    None,
}
#[unsafe(no_mangle)]
pub fn optional() -> unsafe fn(*mut Option<Rows>) {
    std::ptr::drop_in_place::<Option<Rows>>
}

#[unsafe(no_mangle)]
pub fn data() -> unsafe fn(*mut Data) {
    std::ptr::drop_in_place::<Data>
}

#[unsafe(no_mangle)]
pub fn node() -> unsafe fn(*mut Node) {
    std::ptr::drop_in_place::<Node>
}

const _: () = {
    assert!(size_of::<Side<7>>() == 296 && size_of::<Side<6>>() == 288);
    assert!(std::mem::offset_of!(Side<7>, 3) == 192 && std::mem::offset_of!(Side<6>, 3) == 184);
    assert!(std::mem::offset_of!(Slot, 2) == 40);
    assert!(size_of::<Node>() == 168);
};
