use std::hint::black_box;
use ext::*;
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7, A8 = 8, A9 = 9, A10 = 10, A11 = 11, A12 = 12, A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;
pub struct Users(std::collections::HashMap<User, Info>);
impl Users {
    #[inline(never)]
    fn get(&self, u: &User) -> Option<&Info> { self.0.get(u) }
}
#[repr(C)]
pub struct Exchange { pad0: [u8; 0x7b8], allow4: bool, allow_hi: bool, pad1: [u8; 0x14d8 - 0x7ba], users: Users, rest: [u8; 0x100] }
impl Exchange {
    fn user_info(&self, u: &User) -> Option<&Info> { self.users.get(u) }
}
pub struct Args(pub [u64; 6]);
pub struct Built(pub [u64; 20]);
impl Built {
    #[inline(never)]
    fn from_args(a: &Args) -> Built { let a = black_box(a); black_box(Built([a.0[0]; 20])) }
}
#[inline(never)]
fn finish(ex: &mut Exchange, user: User, b: Built) -> ActionResultWrap {
    black_box((ex, user, b));
    black_box(Ok(Success::Unit))
}
#[inline(never)]
pub fn class_gate_handler(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_class_gate(a, user, ex)
}
#[inline(always)]
fn perform_class_gate(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let info = ex.user_info(&{ user }).unwrap_or(&*DEFAULT);
    let ok = if info.class == Class::C4 { ex.allow4 } else { ex.allow_hi || info.class < Class::C3 };
    if !ok { return Err(ActionError::Class); }
    finish(ex, user, Built::from_args(a))
}
fn main() {
    let mut ex: Box<Exchange> = unsafe { Box::new_zeroed().assume_init() };
    let f: fn(&Args, User, &mut Exchange) -> ActionResultWrap = black_box(class_gate_handler);
    let _ = black_box(f(&Args([0; 6]), User([0; 20]), &mut ex));
}
