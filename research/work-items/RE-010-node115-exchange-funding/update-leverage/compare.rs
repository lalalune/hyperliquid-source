#![forbid(unsafe_code)]
use exchange::{
    clearinghouse::leverage_aggregate::{Fault, Row, User},
    funding_settlement::{Account, DistributionFault, FundingPositions, MixedFundingLedger},
    funding_settlement_user::{Position, Timestamp},
};
use std::io::{self, BufRead};

fn main() {
    for (i, line) in io::stdin().lock().lines().enumerate() {
        let words: Vec<u32> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let [n, mode, prior, leverage, _head] = words[..] else {
            panic!()
        };
        let user = [1; 20];
        let mut ledger = MixedFundingLedger::default();
        let incoming = Position {
            margin_mode: mode as u8,
            isolated_balance: 100,
            size: 10,
            funding_accumulators: [-3, 4, 5],
        };
        let old = Position {
            margin_mode: 1 - mode as u8,
            isolated_balance: 77,
            size: -9,
            funding_accumulators: [8, 7, 6],
        };
        let rows = (1..n)
            .map(|k| {
                (
                    k as u64,
                    Position {
                        size: -1,
                        isolated_balance: 100 + k as i64,
                        ..incoming.clone()
                    },
                )
            })
            .collect();
        ledger.accounts.insert(
            user,
            Account {
                cross_balance: 100,
                positions: FundingPositions::Compact(rows),
            },
        );
        ledger.absolute_sizes = (0..4).map(|k| (k, i64::MIN)).collect();
        ledger.leverage_users.insert(
            user,
            User {
                aggregate: 1000,
                assets: [(
                    0,
                    Row {
                        price: 1,
                        side_values: [1234, 1234],
                        side_quantities: [0, 0],
                        size: 1,
                        leverage: 7,
                    },
                )]
                .into(),
            },
        );
        let before: Vec<u8> = match i % 4 {
            0 => vec![],
            1 => vec![1],
            2 => vec![0, 200],
            _ => (2..24).step_by(2).collect(),
        };
        ledger.touched = before.into_iter().map(|k| [k; 20]).collect();
        #[cfg(baseline)]
        {
            let rows = &mut ledger.accounts.get_mut(&user).unwrap().positions;
            assert_eq!(rows.insert(0, old.clone()), None);
            if prior == 0 {
                ledger.zero_leverage.insert((user, 0));
            }
            assert_eq!(rows.insert(0, incoming), Some(old));
            let _ = leverage;
        }
        #[cfg(not(baseline))]
        {
            assert_eq!(
                ledger.insert_position([2; 20], 0, old.clone(), 0),
                Err(old.clone())
            );
            assert!(ledger.zero_leverage.is_empty() && ledger.accounts.len() == 1);
            assert_eq!(
                ledger.insert_position(user, 0, old.clone(), prior),
                Ok(None)
            );
            assert_eq!(ledger.zero_leverage.contains(&(user, 0)), prior == 0);
            assert_eq!(
                ledger.insert_position(user, 0, incoming, leverage),
                Ok(Some(old))
            );
        }
        let rates = (0..4).map(|k| (k, 0.5)).collect();
        let stamp = Timestamp {
            date_word: 0xfd0016.try_into().unwrap(),
            seconds: 59,
            nanos: 501,
        };
        let fault = match ledger.distribute(&rates, &[20; 4], Some(stamp)) {
            Ok(_) => 0,
            Err(DistributionFault::Leverage {
                user: who,
                asset: 0,
                cause: Fault::NewLeverageZero,
            }) if who == user => 1,
            Err(e) => panic!("{e:?}"),
        };
        let secondary = &ledger.leverage_users[&user];
        let account = &ledger.accounts[&user];
        let (tree, p) = match &account.positions {
            FundingPositions::Tree(rows) => (1, &rows[&0]),
            FundingPositions::Compact(rows) => (0, &rows[0].1),
        };
        let [a, b, c] = p.funding_accumulators;
        println!(
            "{tree} {} {fault} {} {} {} {} {} {} {a} {b} {c}",
            ledger.zero_leverage.contains(&(user, 0)) as u8,
            secondary.assets[&0].leverage,
            secondary.aggregate,
            account.cross_balance,
            p.isolated_balance,
            ledger.absolute_sizes[&0],
            ledger.touched.len()
        );
    }
}
