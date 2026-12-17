use exchange::{
    funding_rate::Config,
    funding_read_reset::{distribute_to, DistributionStop, Row},
    funding_settlement::{CompactFundingAccount, CompactFundingLedger, DistributionFault},
    funding_settlement_user::{Fault, Position, Timestamp},
};
use std::collections::{BTreeMap, BTreeSet};

fn build(n: u64, item_count: u64, factor: f64) -> Row {
    Row {
        group_word: 0,
        item_count,
        samples: (0..n)
            .map(|i| (i, vec![(i + 1) as f64 * factor; 1 + i as usize % 3]))
            .collect(),
    }
}
fn main() {
    let empty = BTreeMap::new();
    let configs = [0; 2].map(|_| Config {
        baselines: &empty,
        correction_bounds: &empty,
        default_correction_bound: 0.,
        multipliers: &empty,
    });
    let exclusions = [0; 2].map(|_| BTreeSet::new());
    let time = Timestamp {
        date_word: 0xfd0016.try_into().unwrap(),
        seconds: 59,
        nanos: 501,
    };
    let user = [1; 20];
    for key in 0..6 {
        for mode in 0..2u8 {
            for (stop, kind) in [(2, 0), (0, 1), (0, 2), (1, 1), (1, 2)] {
                let mut rows = [build(7, 7, 0.0001), build(3, 4, -0.001)];
                let mut ledgers = [0, 1].map(|i| {
                    let mut ledger = CompactFundingLedger::default();
                    ledger.absolute_sizes.insert(key, i64::MIN);
                    let margin_mode = mode ^ i as u8;
                    let mut account = CompactFundingAccount {
                        cross_balance: 100,
                        ..Default::default()
                    };
                    account.positions.push_back((
                        key,
                        Position {
                            margin_mode,
                            isolated_balance: 100,
                            size: if margin_mode == 0 { 3 } else { -3 },
                            funding_accumulators: [5, i64::MAX - 1, i64::MIN + 1],
                        },
                    ));
                    if i == stop {
                        account.positions.push_back((
                            6,
                            Position {
                                margin_mode: 0,
                                isolated_balance: 9,
                                size: 2,
                                funding_accumulators: [11, 12, 13],
                            },
                        ));
                    }
                    ledger.accounts.insert(user, account);
                    ledger
                });
                print!("{key} {mode} {stop} {kind}");
                let outcome = distribute_to(
                    &mut rows,
                    &configs,
                    &exclusions,
                    &mut ledgers,
                    |_| unreachable!(),
                    |i, ledger, rates| {
                        let mut prices = [1000000; 7];
                        prices[6] = i64::MAX as u64;
                        let n = if i == stop && kind == 1 { 6 } else { 7 };
                        let result = ledger.distribute(rates, &prices[..n], Some(time));
                        let (fault, records) = match result {
                            Ok(out) => (0, out.records),
                            Err(DistributionFault::User { user: u, cause }) => {
                                assert_eq!(u, user);
                                let code = match cause {
                                    Fault::OracleIndex { asset: 6 } => 1,
                                    Fault::NotionalRange { asset: 6 } => 2,
                                    _ => panic!(),
                                };
                                (code, vec![])
                            }
                            _ => panic!(),
                        };
                        print!(" {i} {fault} {}", records.len());
                        let fields = records.first().map_or([0; 5], |r| {
                            assert_eq!((r.time, r.user), (time, user));
                            [
                                r.asset,
                                r.payment as u64,
                                r.size as u64,
                                r.rate.to_bits(),
                                r.notional as u64,
                            ]
                        });
                        for v in fields {
                            print!(" {v}");
                        }
                        let account = &ledger.accounts[&user];
                        let pos = &account.positions[0].1;
                        print!(
                            " {} {}",
                            account.cross_balance as u64, pos.isolated_balance as u64
                        );
                        for v in pos.funding_accumulators {
                            print!(" {}", v as u64);
                        }
                        print!(
                            " {} {}",
                            ledger.absolute_sizes[&key] as u64,
                            ledger.touched.len()
                        );
                        assert!(ledger.touched.iter().all(|k| *k == user));
                        if fault != 0 {
                            let tail = &account.positions[1].1;
                            assert_eq!(
                                (tail.isolated_balance, tail.funding_accumulators),
                                (9, [11, 12, 13])
                            );
                            return Err(fault);
                        }
                        if !records.is_empty() {
                            drop(records);
                            print!(" free");
                        }
                        Ok(())
                    },
                );
                assert_eq!(
                    outcome,
                    if stop == 2 {
                        Ok(())
                    } else {
                        Err(DistributionStop::Settlement {
                            row: stop,
                            error: kind,
                        })
                    }
                );
                print!(" lengths");
                for row in rows {
                    for v in row.samples.values() {
                        print!(" {}", v.len());
                    }
                }
                println!();
            }
        }
    }
}
