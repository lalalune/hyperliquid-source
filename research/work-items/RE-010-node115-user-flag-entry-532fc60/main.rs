use std::hint::black_box;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Json(Box<usize>) = 0xc2,
    NotAllowed = 0x92,
    Disabled = 0x108,
    Other([u128; 6]) = 417,
}
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7, A8 = 8, A9 = 9, A10 = 10, A11 = 11, A12 = 12, A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
#[derive(Default)]
pub struct Val { a: [u64; 3], b: u32, flag: Option<bool> }
pub struct L1Map(Vec<(User, Val)>);
pub struct Entry<'a>(&'a mut L1Map, User, [u64; 4]);
impl L1Map {
    #[inline(never)]
    fn entry(&mut self, k: User) -> Entry<'_> { black_box(Entry(self, k, [0; 4])) }
}
impl<'a> Entry<'a> {
    #[inline(never)]
    fn or_default(self) -> &'a mut Val { let e = black_box(self); &mut e.0.0[0].1 }
}
#[repr(C)]
pub struct Exchange { pad: [u8; 0x4b68], map: L1Map, pad2: [u8; 0x29d], on: bool }
pub struct Args { flag: Option<bool> }
#[inline(never)]
pub fn user_flag_handler(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_user_flag(a, user, ex)
}
#[inline(always)]
fn perform_user_flag(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    if !ex.on { return Err(ActionError::NotAllowed); }
    if let Some(f) = a.flag {
        ex.map.entry(user).or_default().flag = Some(f);
    }
    Ok(Success::Unit)
}
fn main() {
    let mut ex: Box<Exchange> = unsafe { Box::new_zeroed().assume_init() };
    let f: fn(&Args, User, &mut Exchange) -> ActionResultWrap = black_box(user_flag_handler);
    let _ = black_box(f(&Args { flag: black_box(Some(true)) }, User([0; 20]), &mut ex));
}
