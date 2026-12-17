use exchange::{
    funding_rate::Config,
    funding_read_reset::{distribute_to, Row},
    funding_settlement::{CompactFundingAccount, CompactFundingLedger},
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
    for (a, b) in [(3, 1), (2, 2), (1, 3), (2, -1), (-2, 2), (-1, -2)] {
        for mode in 0..4u8 {
            let mut rows = [build(7, 7, 0.0001), build(3, 4, -0.001)];
            let mut ledgers = [0, 1].map(|row| {
                let mut ledger = CompactFundingLedger::default();
                let mut account = CompactFundingAccount {
                    cross_balance: 100,
                    ..Default::default()
                };
                account.positions.reserve_exact(5);
                for key in [1, 0] {
                    ledger.absolute_sizes.insert(key, i64::MIN);
                    let entry = (
                        key,
                        Position {
                            margin_mode: ((mode ^ row) >> key) & 1,
                            isolated_balance: 100 + key as i64,
                            size: [a, b][key as usize],
                            funding_accumulators: [5, i64::MAX - 1, i64::MIN + 1],
                        },
                    );
                    if key == 1 {
                        account.positions.push_back(entry);
                    } else {
                        account.positions.push_front(entry);
                    }
                }
                assert_eq!(account.positions.as_slices().1.len(), 1);
                ledger.accounts.insert(user, account);
                ledger
            });
            print!("{a} {b} {mode}");
            distribute_to(
                &mut rows,
                &configs,
                &exclusions,
                &mut ledgers,
                |_| unreachable!(),
                |i, ledger, rates| {
                    let out = ledger.distribute(rates, &[1000000; 7], Some(time))?;
                    let account = &ledger.accounts[&user];
                    assert_eq!(out.records.len(), 2);
                    print!(
                        " {i} {} {} {}",
                        out.adjustment.as_ref().map_or(-1, |v| v.asset as i64),
                        account.cross_balance as u64,
                        ledger.touched.len()
                    );
                    for (r, (key, pos)) in out.records.iter().zip(&account.positions) {
                        assert_eq!((r.time, r.user), (time, user));
                        for value in [
                            r.asset,
                            r.payment as u64,
                            r.size as u64,
                            r.rate.to_bits(),
                            r.notional as u64,
                            pos.isolated_balance as u64,
                            pos.funding_accumulators[0] as u64,
                            pos.funding_accumulators[1] as u64,
                            pos.funding_accumulators[2] as u64,
                            ledger.absolute_sizes[key] as u64,
                        ] {
                            print!(" {value}");
                        }
                    }
                    drop(out);
                    print!(" free");
                    Ok::<_, exchange::funding_settlement::DistributionFault>(())
                },
            )
            .unwrap();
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
