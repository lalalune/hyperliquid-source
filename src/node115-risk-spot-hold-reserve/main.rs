//! Independently authored reconstruction of the node #115 `SpotClearinghouse`
//! hold reservation `0x3bf4b00..0x3bf4c25` (Linux x86-64 `hl-node` #115,
//! SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//!
//! Units: `wei` and every `TokenBalance` field are integer token amounts in the
//! token smallest unit (`u64`). `token` is a token index (`usize`). No price or
//! size quantity is involved.
//!
//! Observed in #115 (bytes, offsets, call targets): see the work item
//! `research/work-items/RE-007-node115-risk-spot-hold-reserve`. Names of types,
//! fields, functions and the error variant are inferences.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use indexmap::map::Entry;
use indexmap::IndexMap;
use std::collections::{BTreeMap, VecDeque};
use std::hash::RandomState;
use std::hint::black_box;

/// Two-representation ordered map used for per-user token balances (same shape
/// as in `src/node115-risk-spot-balance-guards`).
pub enum SmallMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// Per-token spot balance in wei. `hold_wei` is the reserved part of `total_wei`.
#[derive(Copy, Clone, Default)]
#[repr(C)]
pub struct TokenBalance {
    pub total_wei: u64,
    pub hold_wei: u64,
    pub entry_ntl: u64,
}

/// 80-byte per-user spot state; only the leading balance map is used here.
#[repr(C)]
pub struct SpotUserState {
    pub balances: SmallMap<usize, TokenBalance>,
    pub rest: [u64; 6],
}

/// Call boundary: the balance-map entry value written by #115 `0x3ccabb0` and
/// consumed by `0x3f16820`. Only its size (it is passed in memory) matters here.
pub struct BalanceEntry<'a> {
    pub map: &'a mut SmallMap<usize, TokenBalance>,
    pub rest: [u64; 13],
}

/// Call boundary: balance-map `entry(token)` (#115 `0x3ccabb0`, 16 direct
/// callers). Placeholder body; not a reconstruction.
#[inline(never)]
fn balance_entry(map: &mut SmallMap<usize, TokenBalance>, token: usize) -> BalanceEntry<'_> {
    black_box(BalanceEntry { map, rest: [token as u64; 13] })
}

/// Call boundary: `Entry::or_default` (#115 `0x3f16820`, registered as a
/// foundation window). Placeholder body; not a reconstruction.
#[inline(never)]
fn or_default<'a>(entry: BalanceEntry<'a>) -> &'a mut TokenBalance {
    black_box(entry);
    absent_balance()
}

#[inline(never)]
fn absent_balance<'a>() -> &'a mut TokenBalance {
    black_box(None::<&mut TokenBalance>).unwrap()
}

/// u16-tagged error enum. #115 writes only the tag `0xfa` and passes the value
/// to its drop glue `0x3d08df0` (a jump table over the tags, 46 direct callers).
/// The other variant only gives the type drop glue; its tag is not established.
#[repr(u16)]
pub enum SpotError {
    Message(String) = 0x3d,
    TokenOutOfRange = 0xfa,
}

/// Call boundary standing in for the out-of-line drop of the error value.
#[inline(never)]
fn discard(err: SpotError) {
    black_box(err);
}

/// `SpotClearinghouse` prefix: the token table length at `+0x38` and the
/// user-state `IndexMap` at `+0x370` (entries `+0x370`, indices `+0x388`,
/// `RandomState` keys `+0x3a8`/`+0x3b0`; 0x70-byte buckets with the value first).
#[repr(C)]
pub struct SpotClearinghouse {
    pub head: [u8; 0x28],
    pub tokens: Vec<u64>,
    pub mid: [u8; 0x370 - 0x40],
    pub user_states: IndexMap<[u8; 20], SpotUserState, RandomState>,
}

/// Node #115 `0x3bf4b00..0x3bf4c25` (293 B): reserve `wei` of `token` for an
/// existing user by raising `hold_wei`, only while `hold_wei + wei` fits in
/// `total_wei`. Unknown token: error `0xfa` is dropped and false returned.
/// `wei == 0`: true without a lookup. Unknown user: false, nothing inserted.
/// Missing token balance: created by `or_default` before the check.
#[inline(never)]
pub fn spot_try_add_hold(sc: &mut SpotClearinghouse, user: &[u8; 20], token: usize, wei: u64) -> bool {
    if token >= sc.tokens.len() {
        discard(SpotError::TokenOutOfRange);
        return false;
    }
    if wei == 0 {
        return true;
    }
    let Entry::Occupied(mut state) = sc.user_states.entry(*user) else {
        return false;
    };
    let balance = or_default(balance_entry(&mut state.get_mut().balances, token));
    match checked_hold(balance, wei) {
        Some(hold) => {
            balance.hold_wei = hold;
            true
        }
        None => false,
    }
}

/// `hold_wei + wei` when it neither overflows nor exceeds `total_wei`.
fn checked_hold(balance: &TokenBalance, wei: u64) -> Option<u64> {
    balance.hold_wei.checked_add(wei).filter(|hold| *hold <= balance.total_wei)
}

/// Call-graph context, not a window: #115 `IndexMap::get` (`0x4716cc0`) is a
/// second user of the same `IndexMap::hash` (`0x4717440`) and
/// `RawTable::find` (`0x3ee69c0`) instantiations, which keeps both out of line.
#[inline(never)]
pub fn user_state<'a>(sc: &'a SpotClearinghouse, user: &[u8; 20]) -> Option<&'a SpotUserState> {
    sc.user_states.get(user)
}

#[inline(never)]
fn make() -> SpotClearinghouse {
    SpotClearinghouse { head: [0; 0x28], tokens: Vec::new(), mid: [0; 0x330], user_states: IndexMap::default() }
}

fn main() {
    let mut sc = black_box(make());
    black_box(user_state(&sc, black_box(&[1; 20])).is_some());
    black_box(spot_try_add_hold(&mut sc, black_box(&[0; 20]), black_box(1), black_box(2)));
}
