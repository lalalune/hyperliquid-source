// SPDX-License-Identifier: MIT
use ledger::{distribution::*, IndexedLedger};
use std::io::{self, BufRead};
use std::mem::{offset_of, size_of};

fn address(id: u64) -> [u8; 20] {
    std::array::from_fn(|i| 0x40 + 7 * id as u8 + i as u8)
}

fn main() {
    assert_eq!(size_of::<Record>(), 0x78);
    assert_eq!(offset_of!(Record, secondary), 0x28);
    assert_eq!(offset_of!(Record, gross), 0x60);
    assert_eq!(offset_of!(Secondary, total), 24);
    assert_eq!(size_of::<Split>(), 32);
    assert_eq!(offset_of!(Split, recipient), 8);
    for (case, line) in io::stdin().lock().lines().enumerate() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let mut next = || fields.next().unwrap();
        let mut ledger = IndexedLedger::default();
        let key = next();
        let user = address(next());
        let kind = next();
        let amount = next();
        let primary = (next() == 1, address(next()));
        let secondary = next() == 1;
        let total = next();
        let remainder = address(next());
        let gross = next();
        let rebate = next();
        let protocol = next();
        let rows = (0..next())
            .map(|_| Split {
                numerator: next(),
                recipient: address(next()),
            })
            .collect();
        if next() == 1 {
            for uid in 0..10 {
                let addr = address(uid);
                let cell = ledger
                    .users
                    .entry(addr)
                    .or_default()
                    .credits
                    .entry(key)
                    .or_default();
                cell.extra = next();
                cell.credited = next();
                cell.primary_paid = next();
                cell.net = next();
                cell.protocol = next();
                ledger
                    .secondary
                    .entry(addr)
                    .or_default()
                    .insert(key, next());
            }
        }
        assert_eq!(fields.next(), None);
        eprintln!("case {case}");
        match kind {
            0 => ledger.distribute(
                &user,
                key,
                &Record {
                    primary: primary.0.then_some((amount, primary.1)),
                    secondary: secondary.then_some(Secondary {
                        rows,
                        total,
                        remainder,
                    }),
                    gross,
                    rebate,
                    protocol,
                },
            ),
            1 => ledger.credit_secondary(&user, key, amount),
            2 => ledger.credit_extra(&user, key, amount),
            _ => unreachable!(),
        }
        let mut out = vec![ledger.users.len() as u64, ledger.secondary.len() as u64];
        for uid in 0..10 {
            let a = address(uid);
            if let Some(v) = ledger.lookup(&a).and_then(|r| r.credits.get(&key)) {
                out.extend([1, v.extra, v.credited, v.primary_paid, v.net, v.protocol]);
            } else {
                out.extend([0; 6]);
            }
            match ledger.secondary.get(&a).and_then(|m| m.get(&key)) {
                Some(&n) => out.extend([1, n]),
                None => out.extend([0, 0]),
            }
        }
        println!(
            "{}",
            out.iter().map(u64::to_string).collect::<Vec<_>>().join(" ")
        );
    }
}
