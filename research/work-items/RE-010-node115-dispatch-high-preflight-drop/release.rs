//! Only the compiler-generated Preflight destructor is compared.
//! Opaque Drop hooks keep the two downstream release edges distinct.
#![allow(dead_code)]
use std::hint::black_box;

#[repr(u8)]
enum Success {
    Payload([u128; 7]) = 0,
    Unit = 14,
}

#[repr(u16)]
enum ActionError {
    Payload([u128; 6]) = 0,
    Last = 417,
}

impl Drop for Success {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
impl Drop for ActionError {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
type Preflight = Result<Option<Success>, ActionError>;
fn main() {
    black_box(std::ptr::drop_in_place::<Preflight> as unsafe fn(*mut Preflight));
}
