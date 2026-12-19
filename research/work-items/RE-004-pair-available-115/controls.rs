use super::*;
use risk::{Map, SpotMeta, TokenBalance};
use std::cell::Cell;
use std::mem::{offset_of, size_of};

thread_local! {static CALLS:Cell<usize>=const{Cell::new(0)};}
pub(super) fn alert(value: usize) {
    assert_eq!(value, 0);
    CALLS.set(CALLS.get() + 1);
}

fn house(rows: Map<usize, TokenBalance>) -> SpotClearinghouse {
    let mut s = SpotClearinghouse {
        head: [0; 2],
        meta: SpotMeta {
            spot_infos: Vec::new(),
        },
        mid: [0; 0x370 - 0x28],
        user_states: indexmap::IndexMap::new(),
    };
    s.user_states.insert(
        [3; 20],
        SpotUserState {
            balances: rows,
            ..Default::default()
        },
    );
    s
}
fn bal(total_wei: u64, hold_wei: u64) -> TokenBalance {
    TokenBalance {
        total_wei,
        hold_wei,
        entry_ntl: 1234,
    }
}
fn check(s: &SpotClearinghouse, user: User, k: [usize; 2], out: [u64; 2], alerts: usize) {
    CALLS.set(0);
    assert_eq!(available(k, s, &Cell::new(user)), out);
    assert_eq!(CALLS.get(), alerts);
}
#[test]
fn layout() {
    assert_eq!(offset_of!(SpotClearinghouse, user_states), 0x370);
    assert_eq!(offset_of!(SpotUserState, balances), 0);
    assert_eq!(size_of::<SpotUserState>(), 80);
    assert_eq!(size_of::<TokenBalance>(), 24);
    assert_eq!(size_of::<(usize, TokenBalance)>(), 32);
    assert_eq!(offset_of!(TokenBalance, hold_wei), 8);
}
#[test]
fn single_user() {
    let s = house(Map::Small([(0, bal(10, 1)), (1, bal(7, 0))].into()));
    check(&s, [3; 20], [0, 1], [9, 7], 0);
    check(&s, [3; 20], [1, 0], [7, 9], 0);
    check(&s, [3; 20], [0, 0], [9, 9], 0);
    check(&s, [3; 20], [0, 2], [9, 0], 0);
    let mut other = [3; 20];
    other[19] = 4;
    check(&s, other, [0, 1], [0, 0], 0);
}
#[test]
fn overflow_boundary() {
    for tree in [false, true] {
        let r = [
            (0, bal(u64::MAX, 0)),
            (1, bal(u64::MAX, u64::MAX)),
            (3, bal(0, 1)),
            (usize::MAX, bal(1, u64::MAX)),
        ];
        let s = house(if tree {
            Map::Large(r.into())
        } else {
            Map::Small(r.into())
        });
        check(&s, [3; 20], [0, 1], [u64::MAX, 0], 0);
        check(&s, [3; 20], [3, 0], [0, u64::MAX], 1);
        check(&s, [3; 20], [0, 3], [u64::MAX, 0], 1);
        check(&s, [3; 20], [3, usize::MAX], [0, 0], 2);
        check(&s, [3; 20], [3, 3], [0, 0], 2);
    }
}
#[test]
fn wrapped() {
    let mut q = std::collections::VecDeque::with_capacity(4);
    q.extend((0..3).map(|k| (k, bal(99, 1))));
    for _ in 0..3 {
        q.pop_front();
    }
    q.extend((4..8).map(|k| (k, bal(k as u64, 1))));
    assert!(!q.as_slices().1.is_empty());
    check(&house(Map::Small(q)), [3; 20], [7, 4], [6, 3], 0);
}
#[test]
fn multiple_users() {
    let mut s = house(Map::Large(
        (1..=120).map(|k| (k, bal(1000, k as u64))).collect(),
    ));
    s.user_states.insert(
        [7; 20],
        SpotUserState {
            balances: Map::Small([(1, bal(17, 8))].into()),
            ..Default::default()
        },
    );
    check(&s, [3; 20], [1, 120], [999, 880], 0);
    check(&s, [7; 20], [1, 120], [9, 0], 0);
    check(&s, [0; 20], [1, 120], [0, 0], 0);
    s.user_states.clear();
    check(&s, [3; 20], [1, 120], [0, 0], 0);
}
