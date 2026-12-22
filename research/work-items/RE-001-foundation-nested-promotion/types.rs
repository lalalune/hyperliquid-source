use std::mem::{ManuallyDrop, offset_of, size_of};

type Pairs = ManuallyDrop<Vec<[u64; 2]>>;

#[repr(C)]
pub struct E104(Pairs, Pairs, Pairs, u64, ManuallyDrop<Vec<String>>);

const _: () = {
    type Row = (u64, E104);
    assert!(size_of::<Row>() == 112 && offset_of!(Row, 1) == 8);
    assert!(offset_of!(E104, 4) == 80);
};

impl Drop for E104 {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: the four owning fields are live until this single drop.
        unsafe { release(self) }
    }
}

// Model the absence of an unwind edge from element cleanup. No FFI call
// is needed. The control uses the Rust ABI with exactly the same fields.
#[inline(always)]
#[cfg(not(control))]
unsafe extern "C" fn release(row: &mut E104) {
    unsafe { release_fields(row) }
}

#[inline(always)]
#[cfg(control)]
unsafe fn release(row: &mut E104) {
    unsafe { release_fields(row) }
}

#[inline(always)]
unsafe fn release_fields(row: &mut E104) {
    unsafe {
        ManuallyDrop::drop(&mut row.0);
        ManuallyDrop::drop(&mut row.1);
        ManuallyDrop::drop(&mut row.2);
        ManuallyDrop::drop(&mut row.4);
    }
}
