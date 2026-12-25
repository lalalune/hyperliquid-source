#![forbid(unsafe_code)]
//! Credit a user's outstanding per-token rewards.

use std::hint::black_box;

use crate::err::L1Err;
use crate::qtys::SignedNtl;
use crate::state::{record, token_name, Event, StateA, StateB, User};

macro_rules! claim {
    ($name:ident, $state:ty) => {
        #[inline(never)]
        pub fn $name(state: &mut $state, user: &User) -> Result<(), L1Err> {
            let rewards = state.dexes.shared.take_rewards(*user, &state.ledger.meta)?;
            for (token, amount) in rewards {
                let ledger = &mut state.ledger;
                let scale = if token == 0 { 0 } else { ledger.scale(token) };
                record(ledger, *user, token, 0, amount, scale);
                let ntl = ledger.signed_ntl(&state.books, token, amount);
                state.rows.row_mut(*user).gross += SignedNtl(ntl.0 / 10_000);
                let meta = &state.ledger.meta;
                state.sink.send(
                    vec![*user],
                    &{ state.context.time },
                    &state.context.hash(state.kind),
                    Event::Claimed { amount: meta.units(token, amount), name: token_name(token, meta) },
                );
            }
            Ok(())
        }
    };
}

claim!(claim_54e2920, StateA);
claim!(claim_54e3030, StateB);

#[inline(never)]
pub fn anchor() {
    black_box(claim_54e2920 as fn(&mut StateA, &User) -> Result<(), L1Err>);
    black_box(claim_54e3030 as fn(&mut StateB, &User) -> Result<(), L1Err>);
}
