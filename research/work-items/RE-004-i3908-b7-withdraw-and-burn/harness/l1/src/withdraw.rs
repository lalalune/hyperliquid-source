#![forbid(unsafe_code)]
//! Debit a user, add the amount to the per-token totals, then log an event.

use std::hint::black_box;

use crate::err::L1Err;
use crate::ledger::{can_spend, record, token_name, Ledger, SpotMeta, TokenInfo, User};
use crate::qtys::Amount;

/// Request read through a reference (amount `+0x00`, token `+0x08`, flag `+0x10`).
#[repr(C)]
pub struct Request {
    pub amount: u64,
    pub token: usize,
    pub flag: bool,
}

/// 12-byte time value.
#[derive(Clone, Copy)]
#[repr(C, packed(4))]
pub struct Time {
    pub secs: u64,
    pub nanos: u32,
}

pub struct NamedAmount {
    pub name: String,
    pub amount: f64,
}

/// Event value (0xb8 B). Only `Withdrawn` is built here; its tag is the 21st
/// niche value of the first word.
#[rustfmt::skip]
pub enum Event {
    Large(String, [u64; 20]),
    Pad1, Pad2, Pad3, Pad4, Pad5, Pad6, Pad7, Pad8, Pad9, Pad10,
    Pad11, Pad12, Pad13, Pad14, Pad15, Pad16, Pad17, Pad18, Pad19, Pad20,
    Withdrawn(NamedAmount),
}

#[repr(C)]
pub struct State {
    pub pad00: [u64; 12],
    pub time: Time, // +0x60
    pub pad6c: [u32; 5],
    pub ledger: Ledger, // +0x80
    pub pad5e0: [u64; 60],
    pub log_a: u8, // +0x7c0
    pub pad7c1: [u8; 0x3da],
    pub log_b: u8, // +0xb9b
}

/// Boundary for `0x3fbb2a0` (body not modelled).
#[inline(never)]
pub fn log_event(log: &u8, users: Vec<User>, time: Time, ctx: u64, event: Event) {
    black_box((log as *const _ as usize, users, time, ctx));
    black_box(&event);
}

/// Boundary for `0x51fb310` (body not modelled).
#[inline(never)]
pub fn log_event_a(log: &u8, users: Vec<User>, time: Time, ctx: u64, event: Event) {
    black_box((ctx, log as *const _ as usize, time, users));
    black_box(&event);
}

static POW10: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

/// Amount in units of the token.
fn units(token: &TokenInfo, amount: u64) -> f64 {
    amount as f64 / POW10[usize::from(token.wei_decimals)]
}

fn scaled(meta: &SpotMeta, token: usize, amount: u64) -> NamedAmount {
    let name = token_name(token, meta);
    let amount = units(meta.token(token), amount);
    NamedAmount { name, amount }
}

#[inline(always)]
fn withdraw_to_b(
    state: &mut State,
    user: &User,
    request: &Request,
    ctx: u64,
    spent: Option<&mut Option<u64>>,
    event: impl FnOnce(NamedAmount) -> Event,
) -> Result<(), L1Err> {
    let &Request { amount, token, flag } = request;
    if !can_spend(&state.ledger, *user, token, amount) {
        return Err(L1Err::CannotSpend);
    }
    if let Some(spent) = spent {
        if !flag {
            *spent = Some(amount);
        }
    }
    record(&mut state.ledger, *user, token, 1, amount, 0);
    *state.ledger.burnt.entry(token).or_default() += Amount(amount);
    let meta = &state.ledger.meta;
    log_event(&state.log_b, vec![*user], state.time, ctx, event(scaled(meta, token, amount)));
    Ok(())
}

#[inline(always)]
fn withdraw_to_a(
    state: &mut State,
    user: &User,
    request: &Request,
    ctx: u64,
    spent: Option<&mut Option<u64>>,
    event: impl FnOnce(NamedAmount) -> Event,
) -> Result<(), L1Err> {
    let &Request { amount, token, flag } = request;
    if !can_spend(&state.ledger, *user, token, amount) {
        return Err(L1Err::CannotSpend);
    }
    if let Some(spent) = spent {
        if !flag {
            *spent = Some(amount);
        }
    }
    record(&mut state.ledger, *user, token, 1, amount, 0);
    *state.ledger.burnt.entry(token).or_default() += Amount(amount);
    let meta = &state.ledger.meta;
    log_event_a(&state.log_a, vec![*user], state.time, ctx, event(scaled(meta, token, amount)));
    Ok(())
}

/// Targets `0x2a80930` and `0x5479df0` (645 B each).
#[inline(never)]
pub fn withdraw_2a80930(
    state: &mut State,
    user: &User,
    request: &Request,
    ctx: u64,
    spent: Option<&mut Option<u64>>,
    event: fn(NamedAmount) -> Event,
) -> Result<(), L1Err> {
    withdraw_to_b(state, user, request, ctx, spent, event)
}

/// Target `0x5479b60` (645 B).
#[inline(never)]
pub fn withdraw_5479b60(
    state: &mut State,
    user: &User,
    request: &Request,
    ctx: u64,
    spent: Option<&mut Option<u64>>,
    event: fn(NamedAmount) -> Event,
) -> Result<(), L1Err> {
    withdraw_to_a(state, user, request, ctx, spent, event)
}

/// Pending output: amount at `+0x00`, marker at `+0x40`.
#[repr(C)]
pub struct Pending {
    pub spent: Option<u64>,
    pub pad10: [u64; 6],
    pub kind: Option<[u8; 4]>, // +0x40
}

/// Targets `0x28b5120` and `0x537d0a0` (671 B each).
#[inline(never)]
pub fn pending_28b5120(
    pending: &mut Pending,
    user: &User,
    kind: [u8; 4],
    request: &Request,
    ctx: u64,
    state: &mut State,
) -> Result<(), L1Err> {
    withdraw_to_b(state, user, request, ctx, Some(&mut pending.spent), Event::Withdrawn)?;
    pending.kind = Some(kind);
    Ok(())
}

/// Target `0x537d340` (671 B).
#[inline(never)]
pub fn pending_537d340(
    pending: &mut Pending,
    user: &User,
    kind: [u8; 4],
    request: &Request,
    ctx: u64,
    state: &mut State,
) -> Result<(), L1Err> {
    withdraw_to_a(state, user, request, ctx, Some(&mut pending.spent), Event::Withdrawn)?;
    pending.kind = Some(kind);
    Ok(())
}

type AddPending = fn(&mut Pending, &User, [u8; 4], &Request, u64, &mut State) -> Result<(), L1Err>;
type Withdraw =
    fn(&mut State, &User, &Request, u64, Option<&mut Option<u64>>, fn(NamedAmount) -> Event) -> Result<(), L1Err>;

#[inline(never)]
pub fn anchor() {
    black_box(pending_28b5120 as AddPending);
    black_box(pending_537d340 as AddPending);
    black_box(withdraw_2a80930 as Withdraw);
    black_box(withdraw_5479b60 as Withdraw);
    black_box(log_event as fn(&u8, Vec<User>, Time, u64, Event));
    black_box(log_event_a as fn(&u8, Vec<User>, Time, u64, Event));
}
