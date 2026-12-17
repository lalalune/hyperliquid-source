//! RE-010 #3924. Probe source for the #115 arm-34 token_delegate and arm-42
//! vault_distribute handlers (three copies each). ActionError and Success follow
//! RE-010-node115-signer-and-transfer-handlers. Payload layouts, field and
//! callee names are inferred from the loads and call arguments.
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
#[repr(C)]
pub struct TokenDelegate { pad: [u64; 4], amount: u64, pad2: u64, validator: User, other: u8, undelegate: bool }
#[repr(C)]
pub struct VaultDistribute { amount: u64, vault: User }
#[inline(never)]
fn delegate(ex: &mut Exchange, mut user: User, mut validator: User, amount: u64, undelegate: bool) -> Result<(), ActionError> {
    black_box((ex, &mut user, &mut validator, amount, undelegate));
    black_box(Ok(()))
}
#[inline(never)]
fn distribute(ex: &mut Exchange, mut user: User, mut vault: User, amount: u64) -> Result<(), ActionError> {
    black_box((ex, &mut user, &mut vault, amount));
    black_box(Ok(()))
}
#[inline(never)]
pub fn token_delegate(a: &TokenDelegate, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_34(a, user, ex)
}
#[inline(always)]
fn perform_34(a: &TokenDelegate, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let validator = a.validator;
    let amount = a.amount;
    if amount < LIMIT {
        match delegate(ex, user, validator, amount, a.undelegate) { Ok(()) => {}, Err(e) => return Err(e) }
    } else { return Err(ActionError::Overflow(amount)); }
    Ok(Success::Unit)
}
#[inline(never)]
pub fn vault_distribute(a: &VaultDistribute, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_42(a, user, ex)
}
#[inline(always)]
fn perform_42(a: &VaultDistribute, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let vault = a.vault;
    let amount = a.amount;
    if amount < LIMIT {
        match distribute(ex, user, vault, amount) { Ok(()) => {}, Err(e) => return Err(e) }
    } else { return Err(ActionError::Overflow(amount)); }
    Ok(Success::Unit)
}
fn main() {
    let mut ex = Exchange([0; 64]);
    let f: fn(&TokenDelegate, User, &mut Exchange) -> ActionResultWrap = black_box(token_delegate);
    let _ = black_box(f(&TokenDelegate { pad: [0; 4], amount: black_box(1), pad2: 0, validator: User([1; 20]), other: 0, undelegate: black_box(true) }, User([0; 20]), &mut ex));
    let g: fn(&VaultDistribute, User, &mut Exchange) -> ActionResultWrap = black_box(vault_distribute);
    let _ = black_box(g(&VaultDistribute { amount: black_box(1), vault: User([1; 20]) }, User([0; 20]), &mut ex));
}
