#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Json(Box<usize>) = 0xc2,
    Phase = 0x91,
    NotAllowed = 0x92,
    TooLong(*const String) = 0x158,
    Other([u128; 6]) = 417,
}
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
pub struct M(pub Vec<u64>);
#[inline(never)]
pub fn link(m: &mut M, pair: (User, User)) -> Result<(), ActionError> {
    std::hint::black_box((m, pair));
    std::hint::black_box(Ok(()))
}
