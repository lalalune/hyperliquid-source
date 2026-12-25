#![forbid(unsafe_code)]
//! Take a request's amount from a user's spot balance.

use std::hint::black_box;

use crate::err::L1Err;
use crate::qtys::{Amount, SignedNtl};
use crate::state::{boundary, can_spend, record, token_name, StateA, StateB, User};

pub enum Charge {
    None,
    Token { close: bool, token: usize, amount: u64 },
    Dex { close: bool, dex: usize, extra: u64, amount: u64 },
}

macro_rules! charge {
    ($name:ident, $close:ident, $state:ty) => {
        /// Boundary for `0x54ef2c0` and `0x54ef7b0` (body not modelled).
        #[inline(never)]
        pub(crate) fn $close(state: &mut $state, mut user: User) {
            boundary();
            black_box(&mut user);
            black_box(state as *mut _ as usize);
        }

        #[inline(never)]
        pub(crate) fn $name(
            state: &mut $state,
            payer: &User,
            user: &User,
            charge: &Charge,
            mark: bool,
        ) -> Result<(f64, String), L1Err> {
            let (token, amount, close) = match *charge {
                Charge::None => {
                    if mark {
                        state.rows.row_mut(*user).flag = true;
                    }
                    return Ok((0.0, String::new()));
                }
                Charge::Token { token, amount, close } => (token, amount, close),
                Charge::Dex { dex, amount, close, .. } => (state.dexes.row(dex).token, amount, close),
            };
            let ledger = &mut state.ledger;
            if !can_spend(ledger, *payer, token, amount) {
                return Err(L1Err::Balance(token_name(token, &ledger.meta), vec![(token, amount)]));
            }
            let scale = if token == 0 { 0 } else { ledger.meta.quote_per_unit(token) };
            record(ledger, *payer, token, 1, amount, scale);
            let ntl = ledger.signed_ntl(&state.books, token, amount);
            state.rows.row_mut(*payer).gross += SignedNtl(-(ntl.0 / 10_000));
            *state.ledger.burnt.entry(token).or_default() += Amount(amount);
            if close {
                state.rows.row_mut(*payer).flag = false;
                $close(state, *user);
            }
            if mark {
                state.rows.row_mut(*user).flag = true;
            }
            let meta = &state.ledger.meta;
            Ok((meta.units(token, amount), token_name(token, meta)))
        }
    };
}

/// The direct state copy adds to the totals through a function (0x2bfbe20).
#[inline(never)]
pub(crate) fn charge_direct(
    state: &mut StateA,
    payer: User,
    user: User,
    charge: &Charge,
    mark: bool,
) -> Result<(f64, String), L1Err> {
    let (token, amount, close) = match *charge {
        Charge::None => {
            if mark {
                state.rows.0.entry(user).or_default().flag = true;
            }
            return Ok((0.0, String::new()));
        }
        Charge::Token { token, amount, close } => (token, amount, close),
        Charge::Dex { dex, amount, close, .. } => (state.dexes.row(dex).token, amount, close),
    };
    let ledger = &mut state.ledger;
    if !can_spend(ledger, payer, token, amount) {
        return Err(L1Err::Balance(token_name(token, &ledger.meta), vec![(token, amount)]));
    }
    let scale = if token == 0 { 0 } else { ledger.meta.quote_per_unit(token) };
    record(ledger, payer, token, 1, amount, scale);
    let ntl = ledger.signed_ntl(&state.books, token, amount);
    state.accrue(&payer, SignedNtl(-ntl.0), Some(SignedNtl(0)));
    *state.ledger.burnt.entry(token).or_default() += Amount(amount);
    if close {
        state.rows.0.entry(payer).or_default().flag = false;
        close_a(state, user);
    }
    if mark {
        state.rows.0.entry(user).or_default().flag = true;
    }
    let meta = &state.ledger.meta;
    Ok((meta.units(token, amount), token_name(token, meta)))
}

charge!(charge_54e3740, close_b, StateB);
charge!(charge_54e3f00, close_a, StateA);

/// Direct caller, so that the handlers keep internal linkage.
#[inline(never)]
pub fn other_charges(a: &mut StateA, b: &mut StateB, users: &[User; 2], charge: &Charge, mark: bool) -> usize {
    let first = charge_54e3f00(a, &users[0], &users[1], charge, mark);
    let third = charge_direct(a, users[0], users[1], charge, mark);
    black_box(&third);
    let second = charge_54e3740(b, &users[0], &users[1], charge, mark);
    usize::from(black_box(&first).is_ok()) + usize::from(black_box(&second).is_ok())
}

#[inline(never)]
pub fn anchor() {
    black_box(other_charges as fn(&mut StateA, &mut StateB, &[User; 2], &Charge, bool) -> usize);
}
