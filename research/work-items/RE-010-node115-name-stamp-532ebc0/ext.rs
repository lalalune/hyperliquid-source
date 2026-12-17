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
pub struct Names(pub Vec<u64>);
#[derive(Clone, Copy)]
pub struct Stamp(pub [u32; 3]);
#[inline(never)]
pub fn set_name_ref(n: &mut Names, user: User, name: &str, at: &Stamp) -> Result<(), ActionError> {
    std::hint::black_box((n, user, name, at));
    std::hint::black_box(Ok(()))
}
