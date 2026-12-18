// Independently authored from #115 instruction/dataflow observations. MIT.
use std::mem::MaybeUninit;
use std::num::NonZeroUsize;
#[repr(C)]
pub struct Buffer { pub capacity: usize, pub pointer: usize }
pub enum Error { CapacityOverflow, AllocError { align: NonZeroUsize, size: usize } }
pub type Outcome = Result<(usize, usize), Error>;
extern "Rust" {
    fn grow(out: *mut Outcome, old: usize, pointer: usize, new: usize, align: usize, size: usize);
    fn fail(error: Error) -> !;
}
#[no_mangle]
pub unsafe fn reserve_bytes(buffer: &mut Buffer, len: usize, additional: usize) {
    let required = match len.checked_add(additional) {
        Some(n) => n,
        None => fail(Error::CapacityOverflow),
    };
    let capacity = buffer.capacity.wrapping_mul(2).max(required).max(8);
    let mut result = MaybeUninit::<Outcome>::uninit();
    grow(result.as_mut_ptr(), buffer.capacity, buffer.pointer, capacity, 1, 1);
    let result = result.assume_init();
    let (pointer, _) = match result { Ok(value) => value, Err(error) => fail(error) };
    buffer.pointer = pointer;
    buffer.capacity = capacity;
}
