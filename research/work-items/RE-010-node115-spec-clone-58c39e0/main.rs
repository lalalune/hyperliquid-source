use std::hint::black_box;
use std::collections::BTreeMap;
use ext::*;
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7, A8 = 8, A9 = 9, A10 = 10, A11 = 11, A12 = 12, A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;
#[repr(C)]
pub struct Exchange { pad0: [u8; 0x1710], a: A, pad1: [u8; 0x4a78 - 0x1728], b: B, rest: [u8; 0x100] }
pub struct Args { map: BTreeMap<u64, u64>, x: u64 }
#[inline(never)]
pub fn spec_clone_handler(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_spec_clone(a, user, ex)
}
#[inline(always)]
fn perform_spec_clone(a: &Args, user: User, ex: &mut Exchange) -> ActionResultWrap {
    put(&mut ex.a, Spec { map: a.map.clone(), x: a.x }, user, &mut ex.b)?;
    Ok(Success::Unit)
}
fn main() {
    let mut ex: Box<Exchange> = unsafe { Box::new_zeroed().assume_init() };
    let f: fn(&Args, User, &mut Exchange) -> ActionResultWrap = black_box(spec_clone_handler);
    let _ = black_box(f(&Args { map: black_box(BTreeMap::new()), x: 1 }, User([0; 20]), &mut ex));
}
