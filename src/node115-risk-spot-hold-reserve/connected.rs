//! Connected comparison (RE-007-node115-part-risk-28-proof) of the node #115 `SpotClearinghouse`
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

use indexmap::IndexMap;
use indexmap::map::Entry;
use std::hash::RandomState;
use std::hint::black_box;

#[path = "../node115-base/src/l1_map.rs"]
mod l1_map;
pub use l1_map::L1Map as SmallMap;

// The original comparison unit and its input hashes remain reproducible.
#[path = "main.rs"]
mod comparison;
pub use comparison::TokenBalance;

/// 80-byte per-user spot state; only the leading balance map is used here.
#[repr(C)]
pub struct SpotUserState {
    pub balances: SmallMap<usize, TokenBalance>,
    pub rest: [u64; 6],
}

/// u16-tagged error enum. #115 writes only the tag `0xfa` and passes the value
/// to its drop glue `0x3d08df0` (a jump table over the tags, 46 direct callers).
/// Opaque models the 112-byte error storage established by RE-010-node115-error-drop-copies.
/// Its discriminant and payload are placeholders. Only TokenOutOfRange is constructed.
#[repr(u16)]
pub enum SpotError {
    Opaque([u64; 13]),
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
pub fn spot_try_add_hold(
    sc: &mut SpotClearinghouse,
    user: &[u8; 20],
    token: usize,
    wei: u64,
) -> bool {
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
    let balance = state.get_mut().balances.entry(token).or_default();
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
    balance
        .hold_wei
        .checked_add(wei)
        .filter(|hold| *hold <= balance.total_wei)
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
    SpotClearinghouse {
        head: [0; 0x28],
        tokens: Vec::new(),
        mid: [0; 0x330],
        user_states: IndexMap::default(),
    }
}

fn main() {
    let mut sc = black_box(make());
    let mut state = SpotUserState {
        balances: SmallMap::new(),
        rest: [0; 6],
    };
    state.balances.entry(black_box(1)).or_default().total_wei = black_box(2);
    sc.user_states.insert([0; 20], state);
    sc.tokens.resize(2, 0);
    black_box(user_state(&sc, black_box(&[1; 20])).is_some());
    assert!(spot_try_add_hold(
        &mut sc,
        black_box(&[0; 20]),
        black_box(1),
        black_box(2)
    ));
}

#[cfg(test)]
mod reserve_tests {
    use super::*;

    const USER: [u8; 20] = [7; 20];

    fn fixture(rows: usize, large: bool) -> SpotClearinghouse {
        let mut sc = make();
        sc.tokens.resize(130, 0);
        let pairs = (0..rows).map(|i| {
            (
                2 * i,
                TokenBalance {
                    total_wei: 10,
                    hold_wei: 3,
                    entry_ntl: 42,
                },
            )
        });
        let balances = if large {
            SmallMap::Large(pairs.collect())
        } else {
            SmallMap::Small(pairs.collect())
        };
        sc.user_states.insert(
            USER,
            SpotUserState {
                balances,
                rest: [0; 6],
            },
        );
        sc
    }

    fn amounts(sc: &SpotClearinghouse, token: usize) -> (u64, u64, u64) {
        let b = sc.user_states[&USER].balances.get(&token).unwrap();
        (b.total_wei, b.hold_wei, b.entry_ntl)
    }

    #[test]
    #[should_panic(expected = "called `Option::unwrap()` on a `None` value")]
    fn original_comparison_panics_on_occupied_user() {
        let mut sc = comparison::SpotClearinghouse {
            head: [0; 0x28],
            tokens: vec![0; 130],
            mid: [0; 0x330],
            user_states: IndexMap::default(),
        };
        sc.user_states.insert(
            USER,
            comparison::SpotUserState {
                balances: comparison::SmallMap::Small(Default::default()),
                rest: [0; 6],
            },
        );
        comparison::spot_try_add_hold(&mut sc, &USER, 1, 1);
    }

    #[test]
    fn early_returns_leave_the_map_alone() {
        let mut sc = fixture(31, true);
        assert!(!spot_try_add_hold(&mut sc, &USER, 130, 0));
        assert!(spot_try_add_hold(&mut sc, &[8; 20], 129, 0));
        assert!(!spot_try_add_hold(&mut sc, &[8; 20], 129, 1));
        assert!(spot_try_add_hold(&mut sc, &USER, 1, 0));
        assert_eq!(sc.user_states.len(), 1);
        let map = &sc.user_states[&USER].balances;
        assert!(matches!(map, SmallMap::Large(_)));
        assert_eq!(map.len(), 31);
        assert!(map.get(&1).is_none());
    }

    #[test]
    fn rejected_miss_inserts_zero_and_can_change_representation() {
        for (rows, large, after) in [
            (0, false, false),
            (63, false, false),
            (64, false, true),
            (31, true, false),
            (32, true, true),
        ] {
            let mut sc = fixture(rows, large);
            assert!(!spot_try_add_hold(&mut sc, &USER, 1, 1));
            let map = &sc.user_states[&USER].balances;
            assert_eq!(matches!(map, SmallMap::Large(_)), after);
            assert_eq!(map.len(), rows + 1);
            assert_eq!(amounts(&sc, 1), (0, 0, 0));
            for i in 0..rows {
                assert_eq!(amounts(&sc, 2 * i), (10, 3, 42));
            }
        }
    }

    #[test]
    fn occupied_exact_fit_excess_and_wrap() {
        for large in [false, true] {
            let mut sc = fixture(64, large);
            assert!(!spot_try_add_hold(&mut sc, &USER, 2, 8));
            assert_eq!(amounts(&sc, 2), (10, 3, 42));
            assert!(spot_try_add_hold(&mut sc, &USER, 2, 7));
            assert_eq!(amounts(&sc, 2), (10, 10, 42));
            let map = &mut sc.user_states.get_mut(&USER).unwrap().balances;
            assert_eq!(matches!(map, SmallMap::Large(_)), large);
            map.get_mut(&2).unwrap().total_wei = u64::MAX;
            assert!(spot_try_add_hold(&mut sc, &USER, 2, u64::MAX - 10));
            assert!(!spot_try_add_hold(&mut sc, &USER, 2, 1));
            assert_eq!(amounts(&sc, 2), (u64::MAX, u64::MAX, 42));
        }
    }
}
