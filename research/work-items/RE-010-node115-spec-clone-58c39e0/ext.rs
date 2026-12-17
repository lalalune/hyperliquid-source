use std::collections::BTreeMap;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Json(Box<usize>) = 0xc2,
    NotAllowed = 0x92,
    TooLong(*const String) = 0x158,
    Other([u128; 6]) = 417,
}
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
pub struct A(pub Vec<u64>);
pub struct B(pub Vec<u64>);
pub struct Spec { pub map: BTreeMap<u64, u64>, pub x: u64 }
#[inline(never)]
pub fn put(a: &mut A, spec: Spec, user: User, b: &mut B) -> Result<(), ActionError> {
    std::hint::black_box((a, spec, user, b));
    std::hint::black_box(Ok(()))
}
