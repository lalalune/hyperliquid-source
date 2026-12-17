use exchange::{
    funding_rate::Config,
    funding_read_reset::{Distribution, DistributionStop, FundingTime, Row, SampleInterval},
    funding_settlement::{CompactFundingAccount, CompactFundingLedger, DistributionFault},
    funding_settlement_user::{settle_compact, Fault, Position, Timestamp},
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
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|x| x.parse::<i64>().unwrap());
        let words = std::array::from_fn(|_| fields.next().unwrap() as u32);
        let mode = fields.next().unwrap() as u8;
        let size = fields.next().unwrap();
        let kind = fields.next().unwrap();
        let mut rows = [build(7, 7, 0.0001), build(3, 4, -0.001)];
        let mut interval = SampleInterval {
            milliseconds: 1000.try_into().unwrap(),
            last_bucket: 0,
        };
        let mut ledgers = [
            CompactFundingLedger::default(),
            CompactFundingLedger::default(),
        ];
        let user = [1; 20];
        let mut account = CompactFundingAccount {
            cross_balance: 100,
            ..Default::default()
        };
        for (i, (asset, qty)) in [0, 1, 2, 3, 6]
            .into_iter()
            .zip([2, -3, size, 1, 2])
            .enumerate()
        {
            account.positions.push_back((
                asset,
                Position {
                    margin_mode: mode ^ (i as u8 % 2),
                    isolated_balance: 100 + i as i64,
                    size: qty,
                    funding_accumulators: [5, i64::MAX - 1, i64::MIN + 1],
                },
            ));
        }
        ledgers[0].accounts.insert(user, account);
        let mut events = Vec::new();
        let result = Distribution {
            interval: &mut interval,
            rows: &mut rows,
            configs: &configs,
            exclusions: &exclusions,
        }
        .run(
            FundingTime(words),
            &mut ledgers,
            |_| panic!(),
            |i, l, stamp, rates| {
                assert_eq!(i, 0);
                let [date, seconds, nanos] = stamp.0;
                let time = Some(Timestamp {
                    date_word: date.try_into().unwrap(),
                    seconds,
                    nanos,
                });
                let mut prices = [1000000; 7];
                prices[6] = i64::MAX as u64;
                let prices = &prices[..if kind == 1 { 6 } else { 7 }];
                let mut prefix = l.accounts[&user].positions.clone();
                prefix.pop_back();
                let mut cross = 100;
                let pending =
                    settle_compact(&mut prefix, rates, prices, &mut cross, user, time).unwrap();
                let Err(DistributionFault::User { user: u, cause }) =
                    l.distribute(rates, prices, time)
                else {
                    panic!()
                };
                assert_eq!(u, user);
                let code = match cause {
                    Fault::OracleIndex { asset: 6 } => 1,
                    Fault::NotionalRange { asset: 6 } => 2,
                    _ => panic!(),
                };
                let a = &l.accounts[&user];
                assert_eq!(cross, a.cross_balance);
                assert!(prefix.iter().eq(a.positions.iter().take(4)));
                assert!(l.touched.is_empty() && l.absolute_sizes.is_empty());
                events.extend([
                    i as u64,
                    pending.records.len() as u64,
                    a.cross_balance as u64,
                ]);
                for (_, p) in &a.positions {
                    events.push(p.isolated_balance as u64);
                    events.extend(p.funding_accumulators.map(|v| v as u64));
                }
                for r in pending.records {
                    assert_eq!(r.user, user);
                    events.extend([
                        r.asset,
                        r.payment as u64,
                        r.size as u64,
                        r.rate.to_bits(),
                        r.notional as u64,
                        r.time.date_word.get() as u64,
                        r.time.seconds as u64,
                        r.time.nanos as u64,
                    ]);
                }
                Err(code)
            },
        );
        assert_eq!(
            result,
            Err(DistributionStop::Settlement {
                row: 0,
                error: kind
            })
        );
        print!("{line} {}", interval.last_bucket);
        for v in events {
            print!(" {v}");
        }
        print!(" lengths");
        for row in rows {
            for v in row.samples.values() {
                print!(" {}", v.len());
            }
        }
        println!();
    }
}
