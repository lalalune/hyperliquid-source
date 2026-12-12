//! Distinct Arc element types with potentially unwinding destructors.
use std::sync::Arc;
pub struct Payload<const N: usize>([u64; N]);
unsafe extern "Rust" {
    fn inspect_payload(ptr: *const u64, words: usize);
}
impl<const N: usize> Drop for Payload<N> {
    fn drop(&mut self) {
        unsafe { inspect_payload(self.0.as_ptr(), N) };
    }
}

#[repr(C)]
pub struct Pair(Arc<Payload<1>>, Arc<Payload<2>>);
#[repr(C)]
pub struct Padded(u64, Arc<Payload<1>>, Arc<Payload<2>>);

#[unsafe(no_mangle)]
pub static DROP_PAIR: unsafe fn(*mut Pair) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
pub static DROP_PADDED: unsafe fn(*mut Padded) = std::ptr::drop_in_place;
