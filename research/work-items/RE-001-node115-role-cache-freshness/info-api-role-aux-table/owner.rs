// Appended to the sibling Aux projection before compilation.
use std::mem::ManuallyDrop;

#[repr(C)]
pub struct Row {
    fields: ManuallyDrop<Aux>,
    opaque: [u64; 13],
}

impl Drop for Row {
    #[inline(never)]
    fn drop(&mut self) {
        // The wrapper owns the projected fields and drops them exactly once.
        unsafe { ManuallyDrop::drop(&mut self.fields) }
    }
}

type Table = std::collections::HashMap<[u64; 3], Row>;
const _: () = assert!(std::mem::size_of::<Row>() == 0x260);

/// Safety: p must point to an initialized, exclusively owned table.
#[no_mangle]
pub unsafe fn release(p: *mut Table) {
    std::ptr::drop_in_place(p)
}
