// SPDX-License-Identifier: MIT
//! All rows are synthetic. Run the same linked debit body in both builds.
use super::*;
use metadata::{Credit, Meta, Payout, Token};
use node115_overflow_event::overflow_event::{last_site, reset};
use std::mem::offset_of;
use std::panic::{self, AssertUnwindSafe};

const PAYER: User = User([0; 20]);

const fn key(id: u8) -> User {
    let mut bytes = [0; 20];
    bytes[19] = id;
    User(bytes)
}

fn row(rate: u64, account: Option<User>) -> Token {
    Token {
        prefix: [0; 35],
        rate,
        data: [0; 34],
        address: account.map(|k| k.0),
    }
}

fn ledger(total: u64, hold: u64, rate: u64, dest: Option<User>) -> Ledger {
    reset();
    let mut l = Ledger {
        header: [0; 2],
        meta: Meta {
            spots: vec![],
            tokens: vec![row(rate, dest)],
            other: [0; 0x2e8 - 0x30],
            classes: Default::default(),
        },
        meta_tail: [0; 0x360 - size_of::<Meta>()],
        users: Users::new(),
        user_tail: [0; 0x530 - 0x370 - size_of::<Users>()],
        pool: Pool::new(),
        pool_tail: [0; 0x590 - 0x530 - size_of::<Pool>()],
        tracker: Tracker::new(),
    };
    *balance(&mut l.users, &PAYER, 0) = Balance {
        total,
        hold,
        extra: 123,
    };
    l
}

fn apply(l: &mut Ledger, n: u64, address: Option<User>, part: i64, other: i64) {
    let share = Share {
        tag: address.is_some(),
        id: address.unwrap_or(key(1)),
    };
    split(l, &PAYER, 0, n, &share, &Fee { part, other });
}

fn total(l: &Ledger, who: User) -> Option<u64> {
    l.users.get(&who)?.balances.get(&0).map(|b| b.total)
}

fn check(l: &Ledger, expected: (u64, u64, Option<u64>, Option<u64>, u64)) {
    let b = l.users[&PAYER].balances.get(&0).unwrap();
    assert_eq!(b.extra, 123);
    assert_eq!(
        (
            b.total,
            b.hold,
            total(l, key(1)),
            total(l, key(2)),
            l.pool.get(&0).copied().unwrap()
        ),
        expected
    );
    for (k, value) in [(key(1), expected.2), (key(2), expected.3)] {
        assert_eq!(
            l.tracker.get(&k.0).is_some_and(|s| s.contains(&0)),
            value.is_some()
        );
    }
}

fn event(expected: Option<(&str, u32)>) {
    assert_eq!(last_site(Kind::K0).map(|s| (s.file, s.line)), expected);
}

fn expect_panic(f: impl FnOnce(), file: &'static str, line: u32, col: u32) {
    // One process, no concurrent tests. Capture the actual linked location.
    static OBSERVED: std::sync::Mutex<Option<(String, u32, u32)>> = std::sync::Mutex::new(None);
    let old = panic::take_hook();
    panic::set_hook(Box::new(|info| {
        if let Some(p) = info.location() {
            *OBSERVED.lock().unwrap() = Some((p.file().into(), p.line(), p.column()));
        }
    }));
    let result = panic::catch_unwind(AssertUnwindSafe(f));
    panic::set_hook(old);
    let message = result.unwrap_err();
    assert_eq!(
        message.downcast_ref::<&str>(),
        Some(&"called `Option::unwrap()` on a `None` value")
    );
    assert_eq!(
        OBSERVED.lock().unwrap().take(),
        Some((file.to_owned(), line, col))
    );
}

pub fn run() {
    const M: u64 = u64::MAX;
    const SUB: Option<(&str, u32)> = Some(("l1/src/qtys/impl_wei.rs", 6));
    const ADD: Option<(&str, u32)> = Some(("l1/src/qtys/mod.rs", 835));
    let first = Some(key(1));
    let second = Some(key(2));
    assert_eq!(
        (size_of::<User>(), size_of::<Share>(), size_of::<State>()),
        (20, 21, 80)
    );
    assert_eq!((size_of::<Balance>(), size_of::<Tracker>()), (24, 32));
    assert_eq!(
        (
            size_of::<Credit>(),
            size_of::<Payout>(),
            offset_of!(Credit, amount)
        ),
        (32, 40, 24)
    );
    assert_eq!(
        (
            size_of::<Token>(),
            offset_of!(Token, rate),
            offset_of!(Token, address)
        ),
        (344, 280, 322)
    );
    assert_eq!(
        [
            offset_of!(Ledger, meta),
            offset_of!(Ledger, users),
            offset_of!(Ledger, pool),
            offset_of!(Ledger, tracker)
        ],
        [0x10, 0x370, 0x530, 0x590]
    );
    println!(
        "layout ledger offsets 10/370/530/590 hex, user 20, share 21, state 80, balance 24, payout 40"
    );

    let mut l = ledger(80, 30, 25000, second);
    apply(&mut l, 25, first, 6, 0);
    check(&l, (55, 30, Some(6), Some(4), 15));
    event(None);
    assert_eq!(user_count(&l, &key(1)), Some(1));
    assert_eq!(user_count(&l, &key(3)), None);
    println!("25 wei paid, first 6, second 4, pool 15, last-byte key distinction");

    for (total, held, requested, paid, alert) in [
        (80, 30, 49, 49, None),
        (80, 30, 50, 50, None),
        (80, 30, 51, 50, None),
        (M, M - 2, 10, 2, None),
        (M, M, 1, 0, None),
        (M, 0, M, M, None),
        (0, 0, 0, 0, None),
        (3, 4, 0, 0, SUB),
        (3, 4, 9, 0, SUB),
    ] {
        let mut l = ledger(total, held, 0, None);
        apply(&mut l, requested, None, 9, 0);
        check(&l, (total - paid, held, None, None, paid));
        event(alert);
    }
    println!("9 capacity, wrap, zero and invalid-hold cases, borrow event impl_wei.rs:6");

    for (where_to, part, other, credited) in [
        (None, 3, 0, None),
        (first, 0, 0, None),
        (first, -1, 1, None),
        (first, i64::MIN, 0, None),
        (first, 5, i64::MIN, None),
        (first, 3, 0, Some(3)),
        (first, 5, 1, Some(5)),
        (first, i64::MAX, 0, Some(7)),
    ] {
        let mut l = ledger(10, 2, 0, None);
        apply(&mut l, 7, where_to, part, other);
        check(&l, (3, 2, credited, None, 7 - credited.unwrap_or(0)));
        event(None);
    }
    let mut l = ledger(0, 0, 100000, second);
    l.users.clear();
    apply(&mut l, 5, first, 1, 0);
    assert_eq!(l.users.len(), 3);
    assert_eq!(total(&l, PAYER), Some(0));
    for k in [key(1), key(2)] {
        assert_eq!(total(&l, k), Some(0));
        assert!(l.tracker.get(&k.0).unwrap().contains(&0));
    }
    assert_eq!(l.pool.get(&0), Some(&0));
    event(None);
    println!("8 signed/tag checks, missing payer plus two tracked zero credits");

    for (rate, amount, received, pool, alert) in [
        (0, 100, 0, 100, None),
        (50000, 101, 50, 51, None),
        (100000, (1 << 53) + 1, 1 << 53, 1, None),
        (100000, (1 << 53) + 3, (1 << 53) + 4, 0, SUB),
        (100000, M, M, 0, None),
        (101000, 100, 101, 0, SUB),
        (101001, 100, 0, 100, None),
        (M, 100, 0, 100, None),
    ] {
        let mut l = ledger(amount, 0, rate, second);
        apply(&mut l, amount, None, 0, 0);
        check(&l, (0, 0, None, Some(received), pool));
        event(alert);
    }
    let mut l = ledger(11, 2, 100000, second);
    l.meta.classes.insert(0, false);
    apply(&mut l, 5, first, 2, 0);
    check(&l, (6, 2, Some(2), Some(0), 3));
    event(None);
    println!(
        "8 metadata credits including f64 rounding both ways and 101000/101001, membership suppresses amount"
    );

    for side in 0..3 {
        let mut l = ledger(10, 1, 50000, second);
        if side == 2 {
            l.pool.insert(0, M);
        } else {
            balance(&mut l.users, &key(side + 1), 0).total = M;
        }
        apply(&mut l, 8, first, 2, 0);
        check(
            &l,
            (
                2,
                1,
                Some(if side == 0 { M } else { 2 }),
                Some(if side == 1 { M } else { 3 }),
                if side == 2 { M } else { 3 },
            ),
        );
        event(ADD);
    }
    let mut l = ledger(12, 2, 50000, first);
    apply(&mut l, 10, first, 4, 0);
    check(&l, (2, 2, Some(7), None, 3));
    assert_eq!(l.tracker.get(&key(1).0).unwrap().len(), 1);
    let mut l = ledger(12, 2, 50000, Some(PAYER));
    apply(&mut l, 10, Some(PAYER), 4, 0);
    check(&l, (9, 2, None, None, 3));
    assert!(l.tracker.get(&PAYER.0).unwrap().contains(&0));
    event(None);
    println!("3 separate saturating credits, coincident recipients and payer self-credit");

    let mut l = ledger(66, 0, 100000, None);
    for id in 1..=65 {
        apply(&mut l, 1, Some(key(id)), 1, 0);
        assert_eq!(l.tracker.is_large(), id == 65);
    }
    assert_eq!(l.users.len(), 66);
    assert_eq!(total(&l, PAYER), Some(1));
    for id in 1..=65 {
        assert_eq!(total(&l, key(id)), Some(1));
        assert!(l.tracker.get(&key(id).0).unwrap().contains(&0));
    }
    let mut l = ledger(0, 0, 0, None);
    for token in 1..=65 {
        l.meta.tokens.push(row(100000, second));
        balance(&mut l.users, &PAYER, token).total = 2;
        split(
            &mut l,
            &PAYER,
            token,
            2,
            &Share {
                tag: false,
                id: key(1),
            },
            &Fee { part: 0, other: 0 },
        );
        assert_eq!(l.users[&key(2)].balances.get(&token).unwrap().total, 2);
        assert_eq!(l.pool.get(&token), Some(&0));
        assert!(l.tracker.get(&key(2).0).unwrap().contains(&(token as u64)));
    }
    assert!(l.users[&key(2)].balances.is_large() && l.pool.is_large());
    event(None);
    println!("65 distinct recipients and 65 token indices, actual map growth and promotion");

    let mut l = ledger(9, 2, 0, None);
    l.meta.tokens.clear();
    expect_panic(
        || apply(&mut l, 7, first, 2, 0),
        "l1/src/spot_meta.rs",
        119,
        33,
    );
    assert_eq!((total(&l, PAYER), total(&l, key(1))), (Some(2), Some(2)));
    assert_eq!(l.users[&PAYER].balances.get(&0).unwrap().hold, 2);
    assert!(l.tracker.get(&key(1).0).unwrap().contains(&0));
    assert!(l.pool.is_empty());
    println!(
        "invalid token panics at spot_meta.rs:119:33 after debit and first credit, pool untouched"
    );
    expect_panic(
        || {
            spot_clearinghouse::types::debit(Wei(0), Wei(1));
        },
        "l1/src/spot_clearinghouse/types.rs",
        159,
        50,
    );
    assert_eq!(add(M, 1), M);
    event(ADD);
    assert_eq!(sub(0, 1), 0);
    event(SUB);
    println!("isolated checked debit panic types.rs:159:50, independent add and subtract controls");
}
