//! Tree insertion of a round bundle whose item drop is out of line and cannot unwind.
include!("alloc.rs");
use std::collections::btree_map::VacantEntry;

#[repr(C)]
pub struct Item([u64; 8]);
unsafe extern "Rust" {
    fn opaque(p: *mut Item);
}
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn release_item(p: *mut Item) {
    unsafe { opaque(p) }
}
impl Drop for Item {
    fn drop(&mut self) {
        release_item(self)
    }
}
#[repr(C)]
pub struct Bundle {
    head: [u8; 32],
    items: Vec<Item>,
}

fn main() {
    use std::hint::black_box as b;
    b(VacantEntry::<u64, Bundle>::insert_entry as fn(_, _) -> _);
    b(std::ptr::drop_in_place::<Vec<Bundle>> as unsafe fn(_));
    b(std::ptr::drop_in_place::<Bundle> as unsafe fn(_));
}
