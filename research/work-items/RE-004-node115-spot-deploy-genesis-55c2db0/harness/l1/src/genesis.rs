// SPDX-License-Identifier: MIT
//! Genesis of a deployed spot token.
use crate::err::L1Error;
use crate::state::{ledger_genesis, token_name, Checked, Event, State, Time, User};
use crate::spot_meta::SpotMeta;
use std::hint::black_box;

/// Event log (0x51fb310): stores the event. It stands beside its caller, which then knows that the event is only read.
pub struct Entry { users: Vec<User>, time: Time, hash: [u64; 4], event: Event }
#[repr(C)]
pub struct Log { pub log: Vec<Entry> }
impl Log {
    #[inline(never)]
    pub fn send(&mut self, users: Vec<User>, time: &Time, hash: &[u64; 4], event: Event) { self.log.push(Entry { users, time: *time, hash: *hash, event }); }
}

/// Pairs of a token that are quoted in token 0.
fn quoted_pairs(meta: &SpotMeta, token: usize) -> impl Iterator<Item = &usize> + '_ { meta.token(token).pairs.iter().filter(|&&pair| meta.quote(pair) == 0) }

/// Genesis of a deployed spot token.
#[inline(never)]
pub fn genesis(state: &mut State, mode: u8, token: usize, max_supply: &str, no_hyperliquidity: bool) -> Result<(), L1Error> {
    let max_supply = max_supply.parse::<u64>().map_err(L1Error::Parse)?;
    let Checked { balances, px } = ledger_genesis(&mut state.ledger, mode, token, max_supply, no_hyperliquidity, &mut state.shares)?;
    let name = token_name(token, &state.ledger.meta);
    let name = &name;
    for row in balances {
        let (user, amount) = row;
        let event = Event::Genesis { token: name.clone(), amount: state.ledger.meta.units(token, amount) };
        state.log.send(vec![user], &{ state.context.time }, &state.context.hash(state.kind), event);
        state.rows.row_mut(user);
    }
    if px != 0 {
        for &pair in quoted_pairs(&state.ledger.meta, token) {
            state.books.book_mut(pair).genesis_px = px;
        }
    }
    Ok(())
}

#[inline(never)]
pub fn keep() { black_box(genesis as fn(&mut State, _, _, &str, _) -> _); }
