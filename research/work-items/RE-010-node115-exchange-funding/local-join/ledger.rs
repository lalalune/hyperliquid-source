use exchange::funding_settlement::{FundingAccount, FundingLedger};
use exchange::funding_settlement_user::{Position, Timestamp};
use std::io::BufRead;
fn main() {
    let rates = (1..=144)
        .map(|i| (20000 * i, (i as f64 - 72.) / 1024.))
        .collect();
    let time = Timestamp {
        date_word: 0xfd0016.try_into().unwrap(),
        seconds: 59,
        nanos: 501,
    };
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace();
        let key = input.next().unwrap().parse().unwrap();
        input.next().unwrap();
        let mut ledger = FundingLedger::default();
        ledger.absolute_sizes.insert(key, i64::MIN);
        for (i, n) in input.enumerate() {
            let mut acct = FundingAccount {
                cross_balance: 100 + i as i64,
                ..Default::default()
            };
            acct.positions.insert(
                key,
                Position {
                    margin_mode: 0,
                    isolated_balance: 100,
                    size: n.parse().unwrap(),
                    funding_accumulators: [5, -6, 7],
                },
            );
            ledger.accounts.insert([1 + i as u8; 20], acct);
        }
        let out = ledger.distribute(&rates, &[1000000], Some(time)).unwrap();
        print!(
            "{line} : {} {} {} {} {}",
            out.total_payment as u64,
            out.records.len(),
            ledger.absolute_sizes[&key] as u64,
            ledger.touched.len(),
            out.adjustment.map_or(0, |a| a.user[0])
        );
        for r in out.records {
            assert_eq!((r.asset, r.time), (key, time));
            print!(" {} {}", r.user[0], r.payment as u64);
        }
        for a in ledger.accounts.values() {
            print!(" {}", a.cross_balance as u64);
        }
        println!();
    }
}
