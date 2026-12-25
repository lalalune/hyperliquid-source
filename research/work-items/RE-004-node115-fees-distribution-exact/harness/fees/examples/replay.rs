// SPDX-License-Identifier: MIT
//! Reads distribution cases from standard input and prints the ledger and the overflow reports.
use base::Address;
use fees::{Builder, FeeTracker, FillFee, Share};
use l1::qtys::{REPORTS, Wei};
use std::io::{self, BufRead};
use std::mem::{offset_of, size_of};

fn address(id: u64) -> Address {
    Address(std::array::from_fn(|i| 0x40 + 7 * id as u8 + i as u8))
}

fn layout() {
    assert_eq!(size_of::<FillFee>(), 0x78);
    assert_eq!(offset_of!(FillFee, builder), 0x28);
    assert_eq!(offset_of!(FillFee, gross), 0x60);
    assert_eq!(offset_of!(Builder, total), 0x18);
    assert_eq!((size_of::<Share>(), offset_of!(Share, user)), (32, 8));
    assert_eq!(offset_of!(FeeTracker, users), 0xb0);
    assert_eq!(offset_of!(FeeTracker, unclaimed), 0x138);
}

fn main() {
    layout();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|x| x.parse::<u64>().unwrap());
        let mut next = || fields.next().unwrap();
        let mut tracker = FeeTracker::default();
        let token = next();
        let user = address(next());
        assert_eq!(next(), 0);
        let amount = Wei(next());
        let referral = (next() == 1, address(next()));
        let builder = next() == 1;
        let total = Wei(next());
        let owner = address(next());
        let (gross, rebate, trial) = (Wei(next()), Wei(next()), Wei(next()));
        let shares = (0..next())
            .map(|_| Share {
                parts: next(),
                user: address(next()),
            })
            .collect();
        if next() == 1 {
            for id in 0..10 {
                let row = tracker.users.entry(address(id)).or_default();
                let cell = row.tokens.entry(token).or_default();
                cell.volume = Wei(next());
                cell.credited = Wei(next());
                cell.referred = Wei(next());
                cell.net = Wei(next());
                cell.trial = Wei(next());
                let tokens = tracker.unclaimed.entry(address(id)).or_default();
                tokens.insert(token, Wei(next()));
            }
        }
        assert_eq!(fields.next(), None);
        let fee = FillFee {
            referral: referral.0.then_some((amount, referral.1)),
            builder: builder.then_some(Builder {
                shares,
                total,
                user: owner,
            }),
            gross,
            rebate,
            trial,
        };
        tracker.distribute(&user, token, &fee);
        let mut out = vec![tracker.users.len() as u64, tracker.unclaimed.len() as u64];
        for id in 0..10 {
            match tracker.row(&address(id)).and_then(|r| r.tokens.get(&token)) {
                Some(c) => out.extend([
                    1,
                    c.volume.0,
                    c.credited.0,
                    c.referred.0,
                    c.net.0,
                    c.trial.0,
                ]),
                None => out.extend([0; 6]),
            }
            match tracker
                .unclaimed
                .get(&address(id))
                .and_then(|m| m.get(&token))
            {
                Some(n) => out.extend([1, n.0]),
                None => out.extend([0, 0]),
            }
        }
        let words: Vec<_> = out.iter().map(u64::to_string).collect();
        let reports: Vec<_> = REPORTS
            .take()
            .iter()
            .map(|(kind, at)| format!("{kind}:{}:{}:{}", at.file(), at.line(), at.column()))
            .collect();
        println!("{} | {}", words.join(" "), reports.join(" "));
    }
}
