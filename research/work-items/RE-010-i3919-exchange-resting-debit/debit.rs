//! Exercise the lookups with the signed-bound kernel on synthetic exchange accounts.
include!("../RE-010-i3919-exchange-resting-side/resting.rs");

use node115_signed_bound_kernel::{observe, Observation, Row as Exposure};
use std::io::{self, BufRead};

fn debit(book: &Book, user: User, key: usize, side: Side) -> (u64, String) {
    let mut trace = String::new();
    if node115_fees::is_privileged_open_order_address(&user.0) {
        return (0, trace);
    }
    let Some(a) = account(book, &user) else {
        return (0, trace);
    };
    let Some(r) = a.rows.get(&key) else {
        return (a.aggregate, trace);
    };
    let div = u64::from(r.divisor);
    let add = r.sides[side as usize] / div;
    let upper = a.aggregate.checked_add(add).unwrap_or_else(|| {
        trace.push('A');
        u64::MAX
    });
    let exposure = Exposure {
        multiplier: r.multiplier.get(),
        a: r.sides[0],
        b: r.sides[1],
        c: r.budgets[0],
        d: r.budgets[1],
        signed: r.quantity,
    };
    let Observation::Word(value) = observe(exposure) else {
        unreachable!("nonzero multiplier excludes the signed diagnostic")
    };
    let result = upper.checked_sub(value / div).unwrap_or_else(|| {
        trace.push('S');
        0
    });
    (result, trace)
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let user_hex = words.next().unwrap();
        let user = User(std::array::from_fn(|i| {
            u8::from_str_radix(&user_hex[2 * i..2 * i + 2], 16).unwrap()
        }));
        let mut next = || words.next().unwrap().parse::<u64>().unwrap();
        let key = next() as usize;
        let side = match next() {
            0 => Side::Bid,
            1 => Side::Ask,
            _ => panic!("invalid side"),
        };
        let mut book = Book::new();
        let count = next();
        for i in 0..count {
            let mut u = user;
            if i + 1 < count {
                u.0[19] ^= 1;
            }
            let mut a = Account {
                rows: IndexMap::new(),
                aggregate: next(),
            };
            for _ in 0..next() {
                let k = next() as usize;
                let row = Row {
                    multiplier: next().try_into().unwrap(),
                    sides: [next(), next()],
                    budgets: [next(), next()],
                    quantity: next() as i64,
                    divisor: u32::try_from(next()).unwrap(),
                };
                assert!(insert(&mut a, k, row).is_none());
            }
            open(&mut book, u, a);
        }
        assert!(words.next().is_none());
        let (a, b) = resting(&book, user, key, side);
        let (debit, events) = debit(&book, user, key, side);
        println!("{a} {b} {debit} [{events}]");
    }
}
