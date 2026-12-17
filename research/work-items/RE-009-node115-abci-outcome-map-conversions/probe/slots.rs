//! Buffers of executed-row slots.
include!("types.rs");

fn main() {
    use std::hint::black_box as b;
    use std::ptr::drop_in_place as glue;
    b(glue::<std::vec::IntoIter<Vec<Slot>>> as unsafe fn(_));
    b(glue::<Vec<Slot>> as unsafe fn(_));
}
