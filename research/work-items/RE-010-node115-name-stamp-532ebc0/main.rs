use std::hint::black_box;
use ext::*;
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7, A8 = 8, A9 = 9, A10 = 10, A11 = 11, A12 = 12, A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;
#[repr(C)]
pub struct Exchange { pad0: [u8; 0x60], at: Stamp, pad: [u8; 0x1348 - 0x60 - std::mem::size_of::<Stamp>()], names: Names, rest: [u8; 0x100] }
pub struct Args { name: String }
#[inline(never)]
pub fn name_stamp_handler(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_name_stamp(a, user, ex)
}
#[inline(always)]
fn perform_name_stamp(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let at = ex.at;
    if a.name.len().min(101) == 101 { return Err(ActionError::TooLong(&a.name)); }
    match set_name_ref(&mut ex.names, user, &a.name, &at) { Ok(()) => {}, Err(e) => return Err(e) }
    Ok(Success::Unit)
}
fn main() {
    let mut ex: Box<Exchange> = unsafe { Box::new_zeroed().assume_init() };
    let f: fn(&Args, User, &mut Exchange) -> ActionResultWrap = black_box(name_stamp_handler);
    let _ = black_box(f(&Args { name: black_box(String::new()) }, User([0; 20]), &mut ex));
}
