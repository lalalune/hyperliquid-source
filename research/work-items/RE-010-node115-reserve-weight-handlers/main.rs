//! RE-010 #3924. Probe source for the #115 arm-66 reserve_request_weight
//! handlers 0x285e2d0, 0x58c2300 and 0x58c23a0. ActionError and Success follow
//! RE-010-node115-signer-and-transfer-handlers (rates.rs, main.rs). The payload
//! split (amount word, then an opaque tail at +8) and the callee are inferred.
use std::hint::black_box;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Json(Box<usize>) = 0xc2,
    Disabled = 0x108,
    PriorKey = 0x120,
    Overflow(u64) = 0x154,
    TooLong(*const String) = 0x158,
    Class = 0x185,
    Other([u128; 6]) = 417,
}
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7, A8 = 8, A9 = 9, A10 = 10, A11 = 11, A12 = 12, A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;
const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
pub struct Exchange([u64; 64]);
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
pub struct Rest([u64; 4]);
#[repr(C)]
pub struct ReserveRequestWeight { amount: u64, rest: Rest }
#[inline(never)]
fn reserve(ex: &mut Exchange, mut user: User, amount: u64, rest: &Rest) -> Result<(), ActionError> {
    black_box((ex, &mut user, amount, rest));
    black_box(Ok(()))
}
#[inline(never)]
pub fn reserve_request_weight(a: &ReserveRequestWeight, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_66(a, user, ex)
}
#[inline(always)]
fn perform_66(a: &ReserveRequestWeight, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let amount = a.amount;
    if amount < LIMIT {
        match reserve(ex, user, amount, &a.rest) { Ok(()) => {}, Err(e) => return Err(e) }
    } else { return Err(ActionError::Overflow(amount)); }
    Ok(Success::Unit)
}
fn main() {
    let mut ex = Exchange([0; 64]);
    let f: fn(&ReserveRequestWeight, User, &mut Exchange) -> ActionResultWrap = black_box(reserve_request_weight);
    let _ = black_box(f(&ReserveRequestWeight { amount: black_box(1), rest: Rest([0; 4]) }, User([0; 20]), &mut ex));
}
