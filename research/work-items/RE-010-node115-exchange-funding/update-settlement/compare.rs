// Adapted from the parent MIT ledger comparator for updates before settlement.
#![forbid(unsafe_code)]
use exchange::{
    funding_settlement::{Account, FundingPositions, MixedFundingLedger},
    funding_settlement_user::{Position, Timestamp},
};
use std::collections::BTreeMap;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let mut next = || words.next().unwrap().parse::<i128>().unwrap();
        let case = next() as usize;
        let n = next() as u64;
        let rates = (0..n)
            .map(|i| (i, f64::from_bits(next() as u64)))
            .collect::<BTreeMap<_, _>>();
        let prices: Vec<u64> = (0..n).map(|_| next() as u64).collect();
        let absolute_sizes = (0..n).map(|i| (i, next() as i64)).collect();
        let mut ledger = MixedFundingLedger {
            absolute_sizes,
            ..Default::default()
        };
        let count = next();
        let restricted = next() != 0;
        let allowed = (0..next()).map(|_| [next() as u8; 20]).collect();
        ledger.active_users = restricted.then_some(allowed);
        ledger.touched = (0..next()).map(|_| [next() as u8; 20]).collect();
        let mut order = Vec::new();
        let mut previous = Vec::new();
        for _ in 0..count {
            let user = [next() as u8; 20];
            order.push(user);
            let cross_balance = next() as i64;
            let mut tree = BTreeMap::new();
            for _ in 0..next() {
                let asset = next() as u64;
                if case % 2 == 0 {
                    ledger.zero_leverage.insert((user, asset));
                }
                tree.insert(
                    asset,
                    Position {
                        margin_mode: next() as u8,
                        isolated_balance: next() as i64,
                        size: next() as i64,
                        funding_accumulators: std::array::from_fn(|_| next() as i64),
                    },
                );
            }
            let key = [0, 1, 3, 0, tree.len() as u64 - 1, 2][case / 3 % 6];
            let incoming = tree.remove(&key).unwrap();
            if case % 3 == 2 {
                tree.insert(
                    key,
                    Position {
                        margin_mode: 1 - incoming.margin_mode,
                        isolated_balance: 77,
                        size: -9,
                        funding_accumulators: [8, 7, 6],
                    },
                );
            }
            let mut positions = FundingPositions::Compact(tree.into_iter().collect());
            match positions.insert(key, incoming) {
                None => previous.push(2),
                Some(old) => {
                    previous.extend([old.margin_mode as i64, old.isolated_balance, old.size]);
                    previous.extend(old.funding_accumulators);
                }
            }
            ledger.accounts.insert(
                user,
                Account {
                    positions,
                    cross_balance,
                },
            );
        }
        assert!(words.next().is_none());
        let stamp = Timestamp {
            date_word: 0xfd0016.try_into().unwrap(),
            seconds: 59,
            nanos: 501,
        };
        let out = ledger.distribute(&rates, &prices, Some(stamp)).unwrap();
        let (who, asset) = match out.adjustment {
            Some(item) => (item.user[0], item.asset),
            None => (0, 0),
        };
        print!(
            "{} {} {who} {asset} {}",
            out.total_payment,
            out.saturations,
            out.records.len()
        );
        for record in out.records {
            assert_eq!(record.time, stamp);
            print!(
                " {} {} {} {} {} {}",
                record.asset,
                record.payment,
                record.size,
                record.rate.to_bits(),
                record.notional,
                record.user[0]
            );
        }
        let mut tags = Vec::new();
        for user in order {
            let account = ledger.accounts.remove(&user).unwrap();
            print!(" {}", account.cross_balance);
            let positions: Vec<_> = match account.positions {
                FundingPositions::Compact(rows) => {
                    tags.push(0);
                    rows.into_iter().collect()
                }
                FundingPositions::Tree(rows) => {
                    tags.push(1);
                    rows.into_iter().collect()
                }
            };
            for (i, (key, p)) in positions.into_iter().enumerate() {
                assert_eq!(key, i as u64);
                let [a, b, c] = p.funding_accumulators;
                print!(" {} {a} {b} {c}", p.isolated_balance);
            }
        }
        for v in ledger.absolute_sizes.values() {
            print!(" {v}");
        }
        print!(" {}", ledger.touched.len());
        for user in ledger.touched {
            assert_eq!(user, [user[0]; 20]);
            print!(" {}", user[0]);
        }
        for tag in tags {
            print!(" {tag}");
        }
        for v in previous {
            print!(" {v}");
        }
        println!();
    }
}
