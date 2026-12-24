#![forbid(unsafe_code)]
//! ClaimRewards: pay each claimed token row to the user, add its value to the user row and log it.

use std::hint::black_box;

use crate::error::Error;
use crate::events::{token_name, Event};
use crate::ledger::{claim_rewards, record, User};
use crate::qtys::SignedNtl;
use crate::totals::{token_ntl, State};

/// Target 0x54e2920 (1,798 B).
#[inline(never)]
pub fn claim_54e2920(state: &mut State, user: User) -> Result<(), Error> {
    let claims = claim_rewards(&mut state.tracker, user, &state.ledger.meta)?;
    for (token, amount) in claims {
        let px = if token == 0 { 0 } else { state.ledger.meta.price(token) };
        record(&mut state.ledger, user, token, 0, amount, px);
        let ntl = SignedNtl::from_unsigned(token_ntl(&state.ledger, &state.books, token, amount));
        state.rows.entry(user).or_default().gross += SignedNtl(ntl.0 / 10_000);
        state.sink.send(
            vec![user],
            &{ state.context.time },
            &state.context.hash(state.kind),
            Event::Claim { amount: state.ledger.meta.units(token, amount), name: token_name(token, &state.ledger.meta) },
        );
    }
    Ok(())
}

/// Target 0x54e3030 (1,798 B).
#[inline(never)]
pub fn claim_54e3030(state: &mut State, user: User) -> Result<(), Error> {
    let claims = claim_rewards(&mut state.other_tracker, user, &state.ledger.meta)?;
    for (token, amount) in claims {
        let px = if token == 0 { 0 } else { state.ledger.meta.price(token) };
        record(&mut state.ledger, user, token, 0, amount, px);
        let ntl = SignedNtl::from_unsigned(token_ntl(&state.ledger, &state.other_books, token, amount));
        state.other_rows.entry(user).or_default().gross += SignedNtl(ntl.0 / 10_000);
        state.log.send(
            vec![user],
            &{ state.context.time },
            &state.context.hash(state.other_kind),
            Event::Claim { amount: state.ledger.meta.units(token, amount), name: token_name(token, &state.ledger.meta) },
        );
    }
    Ok(())
}

#[inline(never)]
pub fn anchor() {
    black_box(claim_54e2920 as fn(&mut State, User) -> Result<(), Error>);
    black_box(claim_54e3030 as fn(&mut State, User) -> Result<(), Error>);
}
