//! Closing a user's spot balances: remove the user's token rows and credit each row's value. One function per state layout.
use crate::ledger::{record, token_px, User};
use crate::qtys::SignedNtl;
use crate::totals::{token_ntl, State};
use base::L1Map;
use std::collections::{btree_map, vec_deque};

/// Owning iterator over the rows of a map.
pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(tree) => tree.next(),
        }
    }
}

/// The owned rows of a map. The size test vanishes once the types are known; it keeps rustc's MIR inliner from dissolving this small function
/// in its caller, so that LLVM inlines it as a function of its own (a build device).
fn into_rows<K, V>(map: L1Map<K, V>) -> IntoIter<K, V> {
    if std::mem::size_of::<(K, V)>() > 1 << 20 {
        std::process::abort();
    }
    let map = map;
    match map {
        L1Map::Small(rows) => IntoIter::Small(rows.into_iter()),
        L1Map::Large(tree) => IntoIter::Large(tree.into_iter()),
    }
}

macro_rules! close {
    ($name:ident, $books:ident, $rows:ident) => {
        #[inline(never)]
        pub fn $name(state: &mut State, user: User) {
            if let Some(balances) = state.ledger.balances.remove(&user) {
                let _ = base::cached_arguments();
                for (token, amount) in into_rows(balances) {
                    let px = token_px(&state.ledger, token, &state.$books);
                    record(&mut state.ledger, user, token, 0, amount, px);
                    let ntl = SignedNtl::from_unsigned(token_ntl(&state.ledger, &state.$books, token, amount));
                    state.$rows.entry(user).or_default().gross += SignedNtl(ntl.0 / 10_000);
                }
            }
        }
    };
}
/// The direct state copy adds to the totals through a function (0x2c01570).
#[inline(never)]
pub fn close_direct(state: &mut State, user: User) {
    if let Some(balances) = state.ledger.balances.remove(&user) {
        let _ = base::cached_arguments();
        for (token, amount) in into_rows(balances) {
            let px = token_px(&state.ledger, token, &state.books);
            record(&mut state.ledger, user, token, 0, amount, px);
            let ntl = SignedNtl::from_unsigned(token_ntl(&state.ledger, &state.books, token, amount));
            state.accrue(&user, ntl, Some(SignedNtl(0)));
        }
    }
}
close!(close_short, books, rows);
close!(close_long, other_books, other_rows);
