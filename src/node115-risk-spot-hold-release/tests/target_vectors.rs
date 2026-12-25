//! Target-grounded (#115 0x3c0daf0..0x3c0dc2d, RE-007-node115-risk-spot-hold-release)
//! and adversarial tests for `node115-risk-spot-hold-release`.

#[path = "../src/main.rs"]
mod spot_hold_release;

use indexmap::IndexMap;
use spot_hold_release::{
    other_contains, other_get, other_get_mut, other_or_default, other_or_default2, SmallMap,
    SpotClearinghouse, SpotUserState, TokenBalance, Tracker, Wei,
};
use std::collections::{BTreeMap, VecDeque};
use std::mem::{offset_of, size_of};
use std::process::Command;

fn token_balance(map: &SmallMap<usize, TokenBalance>, token: usize) -> TokenBalance {
    match map {
        SmallMap::Small(rows) => rows
            .iter()
            .find(|(key, _)| *key == token)
            .map(|(_, bal)| *bal)
            .unwrap(),
        SmallMap::Large(tree) => *tree.get(&token).unwrap(),
    }
}

fn empty_clearinghouse() -> SpotClearinghouse {
    SpotClearinghouse {
        head: [0u8; 0x10],
        meta: ext::Meta {
            a: 0,
            ptr: std::ptr::null(),
            len: 0,
        },
        tokens: Vec::new(),
        mid: [0u8; 0x370 - 0x40],
        user_states: IndexMap::new(),
        mid2: [0u8; 0x590 - 0x3b8],
        tracker: Tracker { v: Vec::new() },
    }
}

#[test]
fn node115_spot_clearinghouse_and_token_balance_layout_offsets() {
    // Verified #115 binary observations (0x3c0daf0):
    // - self + 0x10: Meta passed to 0x3c479c0
    // - self + 0x370: IndexMap<[u8; 20], SpotUserState>
    // - self + 0x590: Tracker passed to 0x3c003c0
    // - TokenBalance: 24 bytes with hold_wei at +8
    assert_eq!(offset_of!(SpotClearinghouse, meta), 0x10);
    assert_eq!(offset_of!(SpotClearinghouse, user_states), 0x370);
    assert_eq!(offset_of!(SpotClearinghouse, tracker), 0x590);
    assert_eq!(size_of::<TokenBalance>(), 24);
    assert_eq!(offset_of!(TokenBalance, total_wei), 0);
    assert_eq!(offset_of!(TokenBalance, hold_wei), 8);
    assert_eq!(offset_of!(TokenBalance, entry_ntl), 16);
}

#[test]
fn wei_sub_assign_clamps_underflow_to_zero_without_panicking() {
    let mut w = Wei(1_000);
    w -= Wei(250);
    assert_eq!(w.0, 750);

    w -= Wei(750);
    assert_eq!(w.0, 0);

    // #115 impl_wei.rs:6:1 tail: checked_sub borrow reports false and stores 0.
    w -= Wei(1);
    assert_eq!(w.0, 0);

    let mut max_minus_one = Wei(u64::MAX - 1);
    max_minus_one -= Wei(u64::MAX);
    assert_eq!(max_minus_one.0, 0);
}

#[test]
fn spot_hold_release_large_map_exact_deduction_and_underflow_clamp() {
    let mut sc = empty_clearinghouse();
    let user = [0x42u8; 20];
    let mut large = BTreeMap::new();
    large.insert(
        7usize,
        TokenBalance {
            total_wei: Wei(10_000),
            hold_wei: Wei(500),
            entry_ntl: 999,
        },
    );
    sc.user_states.insert(
        user,
        SpotUserState {
            balances: SmallMap::Large(large),
            rest: [1, 2, 3, 4, 5, 6],
        },
    );

    // Exact deduction: sz=12 * px=25 = 300 -> hold_wei becomes 200; total_wei & entry_ntl untouched.
    // A one-row tree is below the L1Map demotion threshold (32), so entry
    // converts the map back to the ring while still selecting token 7.
    sc.spot_hold_release(&user, 7, true, 12, 25);
    match &sc.user_states.get(&user).unwrap().balances {
        SmallMap::Small(rows) => {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0, 7);
            assert_eq!(rows[0].1.total_wei.0, 10_000);
            assert_eq!(rows[0].1.hold_wei.0, 200);
            assert_eq!(rows[0].1.entry_ntl, 999);
        }
        SmallMap::Large(_) => panic!("one-row tree must demote to the ring"),
    }

    // Underflow deduction: 200 - (21 * 10) -> clamps to 0; total_wei & entry_ntl still untouched.
    sc.spot_hold_release(&user, 7, false, 21, 10);
    let bal = token_balance(&sc.user_states.get(&user).unwrap().balances, 7);
    assert_eq!(bal.total_wei.0, 10_000);
    assert_eq!(bal.hold_wei.0, 0);
    assert_eq!(bal.entry_ntl, 999);

    // A tree at the demotion floor stays Large and still deducts the requested token.
    let mut large = BTreeMap::new();
    for token in 0..32 {
        large.insert(
            token,
            TokenBalance {
                total_wei: Wei(10_000),
                hold_wei: Wei(if token == 7 { 500 } else { 1 }),
                entry_ntl: if token == 7 { 999 } else { 0 },
            },
        );
    }
    sc.user_states.insert(
        user,
        SpotUserState {
            balances: SmallMap::Large(large),
            rest: [1, 2, 3, 4, 5, 6],
        },
    );
    sc.spot_hold_release(&user, 7, true, 12, 25);
    match &sc.user_states.get(&user).unwrap().balances {
        SmallMap::Large(m) => {
            assert_eq!(m.len(), 32);
            let bal = m.get(&7).unwrap();
            assert_eq!(bal.total_wei.0, 10_000);
            assert_eq!(bal.hold_wei.0, 200);
            assert_eq!(bal.entry_ntl, 999);
            assert_eq!(m.get(&0).unwrap().hold_wei.0, 1);
        }
        SmallMap::Small(_) => panic!("32-row tree must stay Large"),
    }
}

#[test]
fn spot_hold_release_small_map_and_mul_overflow_early_return() {
    let mut sc = empty_clearinghouse();
    let missing_user = [0x99u8; 20];

    // Overflow in sz * px returns None from spot_token_wei -> early return before inserting user!
    sc.spot_hold_release(&missing_user, 3, true, u64::MAX, 2);
    assert!(
        !other_contains(&sc, &missing_user),
        "overflow early return must not allocate a user_states entry"
    );

    // Pre-populated SmallMap::Small updates front entry hold_wei.
    let small_user = [0x11u8; 20];
    let mut dq = VecDeque::new();
    dq.push_back((
        3usize,
        TokenBalance {
            total_wei: Wei(50),
            hold_wei: Wei(40),
            entry_ntl: 7,
        },
    ));
    sc.user_states.insert(
        small_user,
        SpotUserState {
            balances: SmallMap::Small(dq),
            rest: [0; 6],
        },
    );
    sc.spot_hold_release(&small_user, 3, false, 5, 6);
    match &sc.user_states.get(&small_user).unwrap().balances {
        SmallMap::Small(q) => {
            assert_eq!(q.front().unwrap().1.hold_wei.0, 10);
            assert_eq!(q.front().unwrap().1.total_wei.0, 50);
            assert_eq!(q.front().unwrap().1.entry_ntl, 7);
        }
        SmallMap::Large(_) => panic!("expected Small map"),
    }
}

#[test]
fn user_state_accessors_and_binary_smoke() {
    let mut sc = empty_clearinghouse();
    let user = [0xab; 20];
    assert_eq!(other_get(&sc, &user), 7);
    assert!(!other_get_mut(&mut sc, &user));
    assert!(!other_contains(&sc, &user));

    assert_eq!(other_or_default(&mut sc, user), 0);
    assert!(other_contains(&sc, &user));
    assert!(other_get_mut(&mut sc, &user));
    other_or_default2(&mut sc, user);
    let st = sc.user_states.get(&user).unwrap();
    assert_eq!(st.rest[2], 1);
    assert_eq!(st.rest[4], 1);

    let out = Command::new(env!("CARGO_BIN_EXE_spot_release"))
        .output()
        .expect("run spot_release binary");
    assert!(out.status.success(), "spot_release exited non-zero");
}

#[test]
fn spot_hold_release_small_map_selects_requested_token() {
    // Regression: the small-map entry must select by token key, not the
    // front row, and must insert a default row for an absent token
    // (including a brand-new user with an empty balance map) instead of
    // deducting from another token or panicking on an empty ring.
    let mut sc = empty_clearinghouse();
    let user = [0x22u8; 20];
    let balance = |hold: u64| TokenBalance {
        total_wei: Wei(1_000),
        hold_wei: Wei(hold),
        entry_ntl: 0,
    };
    sc.user_states.insert(
        user,
        SpotUserState {
            balances: SmallMap::Small(VecDeque::from([(3usize, balance(40)), (7, balance(90))])),
            rest: [0; 6],
        },
    );
    // Release token 7: 90 - 5 * 6 = 60; token 3 untouched.
    sc.spot_hold_release(&user, 7, false, 5, 6);
    // Release absent token 5: default row inserted in key order, hold
    // underflows to zero; existing rows untouched.
    sc.spot_hold_release(&user, 5, false, 2, 3);
    match &sc.user_states.get(&user).unwrap().balances {
        SmallMap::Small(q) => {
            let rows: Vec<_> = q.iter().map(|(k, v)| (*k, v.hold_wei.0)).collect();
            assert_eq!(rows, [(3, 40), (5, 0), (7, 60)]);
        }
        SmallMap::Large(_) => panic!("expected Small map"),
    }
    // Brand-new user: empty balance map gains the default row.
    let fresh = [0x33u8; 20];
    sc.spot_hold_release(&fresh, 9, true, 4, 4);
    match &sc.user_states.get(&fresh).unwrap().balances {
        SmallMap::Small(q) => {
            assert_eq!(q.len(), 1);
            assert_eq!((q[0].0, q[0].1.hold_wei.0), (9, 0));
        }
        SmallMap::Large(_) => panic!("expected Small map"),
    }
}
