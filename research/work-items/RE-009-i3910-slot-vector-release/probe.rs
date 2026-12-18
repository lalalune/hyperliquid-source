include!("allocator.rs");
use std::mem::ManuallyDrop;
mod row;
use row::{release_row, Row};

#[repr(transparent)]
pub struct Held(ManuallyDrop<Row>);
impl Drop for Held {
    #[inline(always)]
    fn drop(&mut self) {
        // The wrapper owns the row and suppresses its implicit drop.
        unsafe { release_row(&mut *self.0) }
    }
}
#[no_mangle]
pub fn release(v: Vec<Held>) {
    drop(v)
}

const _: () = assert!(std::mem::size_of::<Held>() == 96);
