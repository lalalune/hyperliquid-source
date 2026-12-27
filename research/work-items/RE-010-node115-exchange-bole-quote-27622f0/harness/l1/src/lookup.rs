//! 0x27622f0: quote one operation on the user's bole, then hold the clearinghouse to a raised balance.
use base::l1_map::L1Map;
use base::{Reserve, Time, UserBole};
use std::hint::black_box;

#[derive(Clone, Copy)]
pub enum Op { Borrow, Supply(u64), Repay(u64), Withdraw }
pub struct Engine(pub [u64; 4]);
#[repr(C)]
pub struct Clearinghouse { pub head: [u64; 2], pub inner: Inner }
#[repr(C)]
pub struct Inner(pub [u64; 4]);

/// Request of the caller: +0 limit, +0x10 op, +0x20 clearinghouse, +0x28 reserves, +0x30 token, +0x38 bole, +0x40 time, +0x4c user.
pub struct Req<'a> {
    pub now: Time,
    pub user: [u8; 20],
    pub token: u64,
    pub op: Op,
    pub limit: Option<u64>,
    pub ch: &'a Clearinghouse,
    pub reserves: &'a L1Map<u64, Reserve>,
    pub bole: Option<&'a UserBole>,
}
/// Arguments of the attempts.
pub struct Plan<'a> {
    pub now: Time,
    pub user: [u8; 20],
    pub token: u64,
    pub op: Op,
    pub reserves: &'a L1Map<u64, Reserve>,
    pub limit: Option<u64>,
    pub inner: &'a Inner,
}
pub struct Done { pub reserve: Reserve, pub bole: UserBole, pub rest: [u64; 4], pub amount: u64, pub up: bool }
#[derive(Clone, Copy)]
pub enum Refusal { A, B, C, D, E, Short, G }

fn may_unwind() { if black_box(false) { panic!("callee"); } }
/// 0x369a210, reached through the GOT.
#[inline(never)]
pub fn user_bole<'a>(e: &'a Engine, user: &[u8; 20]) -> &'a UserBole { may_unwind(); black_box((e, user)); black_box(None).unwrap() }
/// 0x3bf4fa0, reached through the GOT.
#[inline(never)]
pub fn hold_ok(ch: &Clearinghouse, user: &[u8; 20], token: u64, amount: u64) -> bool { may_unwind(); black_box((ch, user, token, amount)); black_box(true) }
/// 0x2bb52a0, only its boundary.
#[inline(never)]
fn attempts(bole: &UserBole, p: Plan<'_>) -> Result<Option<Done>, Refusal> { may_unwind(); black_box((bole, &p)); black_box(Err(Refusal::A)) }

#[inline(never)]
pub fn quote(engine: &Engine, req: Req<'_>) -> Result<Option<Done>, Refusal> {
    let Req { user, token, limit, op, now, ch, reserves, bole } = req;
    let done = attempts(
        match bole {
            Some(bole) => bole,
            None => user_bole(engine, &{ user }),
        },
        Plan { now, user, token, op, reserves, limit, inner: &ch.inner },
    )?;
    if let Some(Done { up: true, amount, .. }) = done {
        if !hold_ok(ch, &{ user }, token, amount) {
            return Err(Refusal::Short);
        }
    }
    Ok(done)
}
/// The twin 0x2762570 has two more flag bytes and a first check; its presence keeps the drop glue of the result out of line.
pub struct Flags { pub side: u8, pub level: u8 }
#[inline(never)]
fn attempts_flagged(bole: &UserBole, p: Plan<'_>, f: Flags) -> Result<Option<Done>, Refusal> { may_unwind(); black_box((bole, &p, &f)); black_box(Err(Refusal::B)) }
#[inline(never)]
pub fn quote_flagged(engine: &Engine, req: Req<'_>, f: Flags) -> Result<Option<Done>, Refusal> {
    let Req { now, user, token, op, limit, ch, reserves, bole } = req;
    let bole = match bole {
        Some(bole) => bole,
        None => user_bole(engine, &{ user }),
    };
    let done = attempts_flagged(bole, Plan { now, user, token, op, limit, reserves, inner: &ch.inner }, f)?;
    if let Some(Done { up: true, amount, .. }) = done {
        if !hold_ok(ch, &{ user }, token, amount) {
            return Err(Refusal::G);
        }
    }
    Ok(done)
}
/// Two callers.
#[inline(never)]
pub fn one(e: &Engine, r: Req<'_>) -> bool { matches!(quote(e, r), Ok(Some(_))) }
#[inline(never)]
pub fn two(e: &Engine, r: Req<'_>) -> Result<Option<Done>, Refusal> { black_box(1); quote(e, r) }
#[inline(never)]
pub fn three(e: &Engine, r: Req<'_>) -> Option<u64> { quote_flagged(e, r, Flags { side: 1, level: 2 }).ok().flatten().map(|d| d.amount) }
/// More users of the optional result.
#[inline(never)]
pub fn four(e: &Engine, r: Option<Done>) -> u64 { black_box(e); let n = r.as_ref().map_or(0, |d| d.amount); black_box(&n); n }
pub fn anchor() {
    black_box(three as fn(&Engine, Req<'_>) -> Option<u64>);
    black_box(four as fn(&Engine, Option<Done>) -> u64);
    black_box(one as fn(&Engine, Req<'_>) -> bool);
    black_box(two as fn(&Engine, Req<'_>) -> Result<Option<Done>, Refusal>);
}
