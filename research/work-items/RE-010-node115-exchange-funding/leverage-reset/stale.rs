use exchange::{
    funding_rate::Config,
    funding_read_reset::{distribute_to, DistributionStop, Row},
    funding_settlement::{CompactFundingAccount, CompactFundingLedger, DistributionFault},
    funding_settlement_user::{Position, Timestamp},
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
    use exchange::clearinghouse::leverage_aggregate::{Fault, Row as Secondary, User};
    for value in [1234, u32::MAX as u64, 1 << 32, 1 << 63] {
        for mode in 0..2u8 {
            for stop in 0..=2usize {
                let mut rows = [build(7, 7, 0.0001), build(3, 4, -0.001)];
                let mut ledgers = [0, 1].map(|i| {
                    let mut ledger = CompactFundingLedger::default();
                    ledger.absolute_sizes.insert(0, i64::MIN);
                    let margin_mode = mode ^ i as u8;
                    let mut account = CompactFundingAccount {
                        cross_balance: 100,
                        ..Default::default()
                    };
                    account.positions.push_back((
                        0,
                        Position {
                            margin_mode,
                            isolated_balance: 100,
                            size: if margin_mode == 0 { 3 } else { -3 },
                            funding_accumulators: [5, i64::MAX - 1, i64::MIN + 1],
                        },
                    ));
                    ledger.accounts.insert(user, account);
                    let stale = Secondary {
                        price: 1,
                        side_values: [value, 1234],
                        side_quantities: [0, 0],
                        size: 1,
                        leverage: 7,
                    };
                    ledger.leverage_users.insert(
                        user,
                        User {
                            assets: BTreeMap::from([(0, stale)]),
                            aggregate: 1000,
                        },
                    );
                    if i == stop {
                        ledger.zero_leverage.insert((user, 0));
                    }
                    ledger
                });
                print!("{value} {mode} {stop}");
                let result = distribute_to(
                    &mut rows,
                    &configs,
                    &exclusions,
                    &mut ledgers,
                    |_| unreachable!(),
                    |i, ledger, rates| {
                        let out = ledger.distribute(rates, &[1000000; 7], Some(time));
                        let account = &ledger.accounts[&user];
                        let pos = &account.positions[0].1;
                        let secondary = &ledger.leverage_users[&user];
                        print!(
                            " {i} {} {} {}",
                            u8::from(out.is_err()),
                            account.cross_balance as u64,
                            pos.isolated_balance as u64
                        );
                        for v in pos.funding_accumulators {
                            print!(" {}", v as u64);
                        }
                        print!(
                            " {} {} {} {}",
                            ledger.absolute_sizes[&0] as u64,
                            ledger.touched.len(),
                            secondary.assets[&0].leverage,
                            secondary.aggregate
                        );
                        let batch = out?;
                        assert_eq!(batch.records.len(), 1);
                        drop(batch);
                        print!(" free");
                        Ok(())
                    },
                );
                assert_eq!(
                    result,
                    if stop == 2 {
                        Ok(())
                    } else {
                        Err(DistributionStop::Settlement {
                            row: stop,
                            error: DistributionFault::Leverage {
                                user,
                                asset: 0,
                                cause: Fault::NewLeverageZero,
                            },
                        })
                    }
                );
                print!(" lengths");
                for row in rows {
                    for samples in row.samples.values() {
                        print!(" {}", samples.len());
                    }
                }
                println!();
            }
        }
    }
}
