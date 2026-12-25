//! Behaviour read from the node's code, checked on the rebuild. The staking summary is a stand-in.
use crate::{error::Error, spot::*, spot_meta::*, staking::Staking};
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const A: Address = Address([7; 20]);
const DEAD: Address = Address([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xde, 0xad]);

fn meta() -> SpotMeta {
    let info = |users: &[Address]| TokenInfo {
        head: [0; 32],
        non_circulating_users: users.iter().copied().collect::<BTreeSet<_>>(),
        tail: [0; 8],
    };
    SpotMeta {
        universe: [0; 3],
        tokens: vec![info(&[A]), info(&[]), info(&[A])],
    }
}

fn user(ring: bool, token: u64, total: u64) -> UserSpot {
    let b = Balance {
        total,
        hold: 1,
        entry_ntl: 2,
    };
    UserSpot {
        balances: if ring {
            L1Map::Small(VecDeque::from([(token, b)]))
        } else {
            L1Map::Large(BTreeMap::from([(token, b)]))
        },
        rest: [0; 6],
    }
}

fn spot(token: u64, max: u64, future: u64, balances: &[(Address, u64)]) -> SpotClearinghouse {
    SpotClearinghouse {
        native: None,
        head: [0; 9],
        systems: IndexMap::new(),
        gap: [0; 90],
        user_states: balances.iter().enumerate().map(|(i, (a, n))| (*a, user(i % 2 == 0, token, *n))).collect(),
        gap2: [0; 43],
        max_supply: L1Map::Small(VecDeque::from([(token, max)])),
        future: L1Map::Large(BTreeMap::from([(token, future)])),
    }
}

fn staking(head: [u64; 3], fund_on: bool, fund: u64) -> Staking {
    let mut words = [0; 17];
    words[..3].copy_from_slice(&head);
    Staking { head: words, fund_on, fund }
}

fn numbers(s: &Supply) -> [u64; 4] {
    [s.max, s.total, s.circulating, s.fund]
}

#[test]
fn holders_are_listed_in_order_and_left_out_of_circulation() {
    let system = Address::system(2);
    assert_eq!(system.0[0], 0x32);
    assert_eq!(system.0[1..], [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let mut state = spot(2, 1000, 100, &[(system, 5), (DEAD, 20), (A, 300), (Address([9; 20]), 50)]);
    let Ok(s) = meta().supply(2, &state, &staking([1; 3], true, 9)) else {
        panic!()
    };
    assert!(s.users == [(A, 300), (DEAD, 20)]);
    assert_eq!(numbers(&s), [1000, 900, 580, 0]);
    state.systems.insert(2, 0);
    let Ok(s) = meta().supply(2, &state, &staking([1; 3], true, 9)) else {
        panic!()
    };
    assert!(s.users == [(A, 300), (DEAD, 20), (system, 5)]);
    assert_eq!(numbers(&s), [1000, 900, 575, 0]);
}

#[test]
fn unknown_token_supply_is_zero_and_differences_saturate() {
    let Ok(s) = meta().supply(0, &spot(2, 1000, 0, &[]), &staking([0; 3], false, 0)) else {
        panic!()
    };
    assert_eq!((s.users.len(), numbers(&s)), (0, [0; 4]));
    let Ok(s) = meta().supply(0, &spot(0, 5, 9, &[(A, 3)]), &staking([0; 3], false, 0)) else {
        panic!()
    };
    assert_eq!(numbers(&s), [5, 0, 0, 0]);
}

#[test]
fn token_one_reports_a_larger_maximum() {
    let Ok(s) = meta().supply(1, &spot(1, 10, 0, &[]), &staking([0; 3], false, 0)) else {
        panic!()
    };
    assert_eq!(numbers(&s), [10 + 0x2461_39ca_8000, 10, 10, 0]);
    assert!(matches!(
        meta().supply(1, &spot(1, u64::MAX, 0, &[]), &staking([0; 3], false, 0)),
        Err(Error::Overflow)
    ));
}

#[test]
fn native_token_adds_staked_amounts_and_takes_off_the_fund() {
    let mut state = spot(0, 1000, 0, &[(A, 100)]);
    state.native = Some(0);
    let Ok(s) = meta().supply(0, &state, &staking([1, 2, 3], true, 50)) else {
        panic!()
    };
    assert!(s.users == [(A, 106), (DEAD, 6)]);
    assert_eq!(numbers(&s), [1000, 1000, 838, 50]);
    let Ok(s) = meta().supply(0, &state, &staking([1, 2, 3], false, 50)) else {
        panic!()
    };
    assert_eq!(numbers(&s), [1000, 1000, 888, 0]);
    // The fund is subtracted with the checked quantity type, which reports and gives zero.
    let Ok(s) = meta().supply(0, &state, &staking([0; 3], true, 5000)) else {
        panic!()
    };
    assert_eq!(numbers(&s), [1000, 1000, 0, 5000]);
}

#[test]
fn overflows_are_errors() {
    let mut state = spot(0, 1000, 0, &[(A, u64::MAX)]);
    state.native = Some(0);
    assert!(matches!(meta().supply(0, &state, &staking([1, 0, 0], false, 0)), Err(Error::Overflow)));
    let state = spot(0, 1000, 0, &[(A, u64::MAX), (DEAD, 1)]);
    assert!(matches!(meta().supply(0, &state, &staking([0; 3], false, 0)), Err(Error::Overflow)));
}

#[test]
#[should_panic]
fn a_token_outside_the_metadata_panics() {
    let _ = meta().supply(3, &spot(3, 0, 0, &[]), &staking([0; 3], false, 0));
}
