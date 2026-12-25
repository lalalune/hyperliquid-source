#![forbid(unsafe_code)]
//! Clean-room MIT reconstruction of Node #115 `action-dispatch` (`#3924`) central router entry:
//! - `0x2bfb830..0x2bfbe1a` (1,514 B): central `claim_rewards` handler.

use std::hint::black_box;

use crate::err::L1Err;
use crate::qtys::SignedNtl;
use crate::state::{anchor_add_gross, record, token_name, Event, StateA, User};

#[inline(never)]
pub fn claim_2bfb830(state: &mut StateA, user: &User) -> Result<(), L1Err> {
    let rewards = state.dexes.shared.take_rewards(*user, &state.ledger.meta)?;
    for (token, amount) in rewards {
        let ledger = &mut state.ledger;
        let scale = if token == 0 { 0 } else { ledger.scale(token) };
        record(ledger, *user, token, 0, amount, scale);
        let ntl = ledger.signed_ntl(&state.books, token, amount);
        #[cfg(not(ctl_wrong_net_override))]
        state.add_gross_2a8a8e0(user, ntl, Some(SignedNtl(0)));
        #[cfg(ctl_wrong_net_override)]
        state.add_gross_2a8a8e0(user, ntl, None);
        let meta = &state.ledger.meta;
        state.sink.send(
            vec![*user],
            &{ state.context.time },
            &state.context.hash(state.kind),
            Event::Claimed {
                amount: meta.units(token, amount),
                name: token_name(token, meta),
            },
        );
    }
    Ok(())
}

#[inline(never)]
pub fn anchor() {
    black_box(claim_2bfb830 as fn(&mut StateA, &User) -> Result<(), L1Err>);
    black_box(anchor_add_gross as fn(&mut StateA, &User, SignedNtl, Option<SignedNtl>));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Ledger, StateA};
    use std::mem::offset_of;

    #[test]
    fn central_state_offsets_match_node115() {
        assert_eq!(offset_of!(StateA, ledger), 0x80);
        assert_eq!(offset_of!(StateA, dexes), 0x7c0);
        assert_eq!(offset_of!(StateA, rows), 0x968);
        assert_eq!(offset_of!(StateA, kind), 0xb9a);
        assert_eq!(offset_of!(StateA, sink), 0xb9b);
        assert_eq!(offset_of!(StateA, books), 0x3ad8);
        assert_eq!(offset_of!(Ledger, scales), 0x298);
    }
}
