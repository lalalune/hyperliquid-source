// SPDX-License-Identifier: MIT
use crate::model::Error;
use crate::shares::{simple, wide, Share};
use crate::types::{Address, Clearinghouse, Exchange, SpotUser, UserState};

fn addr(n: u8) -> Address {
    Address::from([n; 20])
}

fn exchange<A>(aux: A) -> Exchange<A> {
    let users = [1, 2, 3]
        .into_iter()
        .map(|id| (addr(id), UserState([0; 15])))
        .collect();
    Exchange {
        head: [0; 0x3f0],
        spot_users: [4, 5]
            .into_iter()
            .map(|id| (addr(id), SpotUser([0; 10])))
            .collect(),
        mid: [0; 0x7c0 - 0x438],
        aux,
        clearinghouses: vec![Clearinghouse {
            head: [0; 12],
            user_states: users,
            tail: [0; 0x510 - 0x60 - 0x48],
        }],
    }
}

fn status(value: Result<(), Error>) -> u16 {
    match value {
        Ok(()) => 0x1a2,
        Err(Error::E317) => 0x13d,
        Err(Error::E318) => 0x13e,
        Err(Error::E319) => 0x13f,
        Err(Error::E320) => 0x140,
        _ => panic!("unexpected status"),
    }
}

fn check(pairs: &[(u8, u64)], expected: u16) {
    let rows: Vec<_> = pairs
        .iter()
        .map(|&(id, amount)| Share {
            amount,
            recipient: addr(id),
        })
        .collect();
    assert_eq!(status(simple(addr(0), &rows, &exchange(()))), expected);
    assert_eq!(
        status(wide(addr(0), &rows, &exchange([0; 0xb70]))),
        expected
    );
}

#[test]
fn empty_and_count_limit() {
    check(&[], 0x1a2);
    check(&[(0, 0); 6], 0x13d);
    check(&[(1, 1), (2, 1), (3, 1), (4, 1), (5, 99_996)], 0x1a2);
}

#[test]
fn checked_total_before_membership() {
    check(&[(0, 0)], 0x13e);
    check(&[(1, 1), (1, u64::MAX)], 0x13e);
    check(&[(4, 100_000)], 0x1a2);
    check(&[(4, 100_000), (5, 1)], 0x13e);
    check(&[(6, 100_001)], 0x13e);
}

#[test]
fn primary_repeat_unknown_and_both_indices() {
    check(&[(0, 1)], 0x13f);
    check(&[(1, 1), (1, 1)], 0x13f);
    check(&[(5, 1), (2, 1)], 0x1a2);
    check(&[(6, 1), (2, 0)], 0x140);
}
