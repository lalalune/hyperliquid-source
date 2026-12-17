//! SystemSpotSend unwind cleanup. Only the Result drop glue is compared.
//! The error method is an opaque boundary. Vec<u8> witnesses a byte buffer.
#![allow(dead_code)]
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(u16)]
enum ActionError {
    Payload([u128; 6]) = 0,
    Last = 417,
}

impl Drop for ActionError {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}

type SpotResult = Result<Vec<u8>, ActionError>;

fn main() {
    black_box(std::ptr::drop_in_place::<SpotResult> as unsafe fn(*mut SpotResult));
}

#[test]
fn result_fits_the_handlers_aligned_return_slot() {
    assert_eq!(std::mem::size_of::<SpotResult>(), 0x70);
    assert_eq!(std::mem::align_of::<SpotResult>(), 16);
    assert_eq!(std::mem::size_of::<SpotResult>(), std::mem::size_of::<ActionError>());
}
