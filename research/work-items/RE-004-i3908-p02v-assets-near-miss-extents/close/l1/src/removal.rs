//! Closing a user's spot balances: remove the user's token rows and credit each row's value.

use std::collections::{btree_map, vec_deque};
use std::hint::black_box;

use node115_base::l1_map::L1Map;

use crate::ledger::{record_px, token_px, User};
use crate::qtys::SignedNtl;
use crate::totals::{token_ntl, State};

/// Owning iterator over an L1Map (same layout as RE-010-i3912-l1map-iterator-drops).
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

fn into_rows<K, V>(map: L1Map<K, V>) -> IntoIter<K, V> {
    match map {
        L1Map::Small(rows) => IntoIter::Small(rows.into_iter()),
        L1Map::Large(tree) => IntoIter::Large(tree.into_iter()),
    }
}

/// Target 0x54ef2c0 (1,260 B).
#[inline(never)]
pub fn close_54ef2c0(state: &mut State, user: User) {
    if let Some(balances) = state.ledger.balances.remove(&user) {
        let _ = node115_base::build_mode::cached_arguments();
        for (token, amount) in into_rows(balances) {
            let px = token_px(&state.ledger, token, &state.books);
            record_px(&mut state.ledger, user, token, 0, amount, px);
            let ntl = SignedNtl::from_unsigned(token_ntl(&state.ledger, &state.books, token, amount));
            state.rows.entry(user).or_default().gross += SignedNtl(ntl.0 / 10_000);
        }
    }
}

#[inline(never)]
pub fn close_54ef7b0(state: &mut State, user: User) {
    if let Some(balances) = state.ledger.balances.remove(&user) {
        let _ = node115_base::build_mode::cached_arguments();
        for (token, amount) in into_rows(balances) {
            let px = token_px(&state.ledger, token, &state.other_books);
            record_px(&mut state.ledger, user, token, 0, amount, px);
            let ntl = SignedNtl::from_unsigned(token_ntl(&state.ledger, &state.other_books, token, amount));
            state.other_rows.entry(user).or_default().gross += SignedNtl(ntl.0 / 10_000);
        }
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(close_54ef2c0 as fn(&mut State, User));
    black_box(close_54ef7b0 as fn(&mut State, User));
}
