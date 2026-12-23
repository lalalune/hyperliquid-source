// UserOutcome settle helper, written from the #115 control flow of 0x28fbb90, 0x57a4430 and 0x57a44a0.
// Plan and settle follow research/work-items/RE-010-i3912-user-outcome-match/outcome.rs, where settle is
// inlined into the executor; here it is a separate function, as in the three #115 callers.
// apply stands for the target plan-apply functions 0x2c25160, 0x555bee0 and 0x555ad20, which are not matched here.
#![allow(improper_ctypes, dead_code)]
pub type Address = [u8; 20];

#[repr(C, u64)]
pub enum Plan {
    A(u8, [u8; 0xd7]) = 0,
    B(u8, [u8; 0xd7]) = 1,
    C(u8, [u8; 0xd7]) = 2,
}

pub struct Exchange([u64; 0x300]);

extern "Rust" {
    fn ext(a: *const u8, b: *const u8, c: *const u8, d: u64) -> u8;
}

#[inline(never)]
pub(crate) fn apply(ex: &mut Exchange, user: &Address, p: Plan) -> u8 {
    unsafe { ext(ex as *const _ as _, user as *const _ as _, &p as *const _ as _, 1) }
}

#[inline(never)]
pub fn settle(user: &Address, ex: &mut Exchange, r: Result<Option<Plan>, u8>) -> u8 {
    match p(r) { Ok(Some(p)) => apply(ex, user, p), Ok(None) => 0x25, Err(s) => s }
}
#[inline(always)]
fn p<T, E>(r: Result<T, E>) -> Result<T, E> { Ok(r?) }
