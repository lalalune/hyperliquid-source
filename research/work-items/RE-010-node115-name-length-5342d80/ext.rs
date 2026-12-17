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
#[inline(never)]
pub fn set_name(n: &mut Names, user: User, name: &str, a: u64, b: u32) -> Result<(), ActionError> {
    if name.len() as u64 == a + b as u64 + user.0[0] as u64 { n.0.push(1); Ok(()) } else { Err(ActionError::NotAllowed) }
}
