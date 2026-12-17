//! RE-010 #3924. Probe source for the #115 arm-20 vote_global and arm-24
//! validator_l1_update_reference_oracle handlers (direct and timed copies).
//! ActionError and Success follow RE-010-node115-signer-and-transfer-handlers;
//! here Success::A10 carries a byte and Success::A12 a 24-byte value. The
//! A12 payload type is not distinguished by these bytes ([u64; 3], a tuple and
//! Vec<u64> compile identically). Payload, ballot and callee names are inferred.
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
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7, A8 = 8, A9 = 9, A10(u8) = 10, A11 = 11, A12([u64; 3]) = 12, A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;
const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;
pub struct Exchange([u64; 64]);
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
pub struct VoteGlobal;
pub struct Ballot([u64; 30]);
#[inline(never)]
fn ballot() -> Ballot {
    black_box(Ballot([0; 30]))
}
#[inline(never)]
fn vote(ex: &mut Exchange, mut user: User, b: Ballot) -> Result<u8, ActionError> {
    black_box((ex, &mut user, &b));
    black_box(Ok(1))
}
#[inline(never)]
pub fn vote_global(a: &VoteGlobal, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_20(a, user, ex)
}
#[inline(always)]
fn perform_20(_a: &VoteGlobal, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let b = ballot();
    let r = vote(ex, user, b)?;
    Ok(Success::A10(r))
}
pub struct Update([u64; 6]);
#[inline(never)]
fn update(ex: &mut Exchange, mut user: User, u: &Update) -> Result<[u64; 3], ActionError> {
    black_box((ex, &mut user, u));
    black_box(Err(ActionError::Class))
}
#[inline(never)]
pub fn validator_l1_update_reference_oracle(a: &Update, user: User, ex: &mut Exchange) -> ActionResultWrap {
    perform_24(a, user, ex)
}
#[inline(always)]
fn perform_24(a: &Update, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let r = update(ex, user, a)?;
    Ok(Success::A12(r))
}
fn main() {
    let mut ex = Exchange([0; 64]);
    let f: fn(&VoteGlobal, User, &mut Exchange) -> ActionResultWrap = black_box(vote_global);
    let _ = black_box(f(&VoteGlobal, User([0; 20]), &mut ex));
    let g: fn(&Update, User, &mut Exchange) -> ActionResultWrap = black_box(validator_l1_update_reference_oracle);
    let _ = black_box(g(&Update([0; 6]), User([0; 20]), &mut ex));
}
