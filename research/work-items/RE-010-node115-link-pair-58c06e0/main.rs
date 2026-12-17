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
pub struct Exchange { pad0: [u8; 0x4c10], m: M, rest: [u8; 0x100] }
#[repr(C)]
pub struct Args { head: [u64; 5], addr: User, kind: u8, flag: bool }
#[inline(never)]
fn unlink(ex: &mut Exchange, pair: (User, User)) -> Result<(), ActionError> {
    black_box((ex, pair));
    black_box(Ok(()))
}
#[inline(never)]
pub fn link_pair_handler(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_link_pair(a, user, ex)
}
#[inline(always)]
fn perform_link_pair(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    if a.flag { link(&mut ex.m, (user, a.addr))?; } else { unlink(ex, (a.addr, user))?; }
    Ok(Success::Unit)
}
fn main() {
    let mut ex: Box<Exchange> = unsafe { Box::new_zeroed().assume_init() };
    let f: fn(&Args, User, &mut Exchange) -> ActionResultWrap = black_box(link_pair_handler);
    let _ = black_box(f(&Args { head: [0; 5], addr: User([0; 20]), kind: 0, flag: black_box(true) }, User([0; 20]), &mut ex));
}
