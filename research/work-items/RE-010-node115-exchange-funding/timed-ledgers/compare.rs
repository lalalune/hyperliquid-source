use node115_funding_rate::Config;
use node115_funding_read_reset::{
    Distribution, DistributionStop, FundingTime, Row, SampleInterval,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::stdin;

fn row(n: u64, count: u64, factor: f64) -> Row {
    Row {
        group_word: 0,
        item_count: count,
        samples: (0..n)
            .map(|k| (k, vec![(k + 1) as f64 * factor; 1 + k as usize % 3]))
            .collect(),
    }
}
fn main() {
    let empty = BTreeMap::new();
    let configs = [(); 2].map(|_| Config {
        baselines: &empty,
        correction_bounds: &empty,
        default_correction_bound: 0.,
        multipliers: &empty,
    });
    let exclusions = [(); 2].map(|_| BTreeSet::new());
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace();
        let time = FundingTime(std::array::from_fn(|_| {
            args.next().unwrap().parse().unwrap()
        }));
        let mut interval = SampleInterval {
            milliseconds: args.next().unwrap().parse().unwrap(),
            last_bucket: args.next().unwrap().parse().unwrap(),
        };
        let stop: usize = args.next().unwrap().parse().unwrap();
        let mut rows = [row(7, 7, 0.0001), row(3, 4, -0.001)];
        let mut calls = Vec::new();
        let mut ledgers = [0, 1];
        let mut events = Vec::new();
        let mut dist = Distribution {
            interval: &mut interval,
            rows: &mut rows,
            configs: &configs,
            exclusions: &exclusions,
        };
        let result = dist.run(
            time,
            &mut ledgers,
            |_| panic!(),
            |i, id, stamp, rates| {
                assert_eq!(i, *id);
                calls.extend(stamp.0);
                events.push(i as u64);
                events.extend(rates.values().map(|v| v.to_bits()));
                if i == stop { Err(17) } else { Ok(()) }
            },
        );
        let taken = result != Ok(false);
        print!("{line} {} {}", u8::from(taken), dist.interval.last_bucket);
        if taken {
            assert_eq!(
                result,
                if stop == 2 {
                    Ok(true)
                } else {
                    Err(DistributionStop::Settlement {
                        row: stop,
                        error: 17,
                    })
                }
            );
            for word in calls {
                print!(" {word}");
            }
            print!(" :");
            for event in events {
                print!(" {event}");
            }
            print!(" lengths");
            for v in dist.rows.iter().flat_map(|r| r.samples.values()) {
                print!(" {}", v.len());
            }
        } else {
            assert!(calls.is_empty());
            assert!(
                dist.rows
                    .iter()
                    .all(|r| r.samples.values().all(|v| !v.is_empty()))
            );
            print!(" skip");
        }
        let retry = dist
            .run::<_, ()>(
                time,
                &mut ledgers[..1],
                |_| panic!("retry diagnostic"),
                |_, _, _, _| panic!("retry settlement"),
            )
            .unwrap();
        println!(" {} {}", u8::from(retry), dist.interval.last_bucket);
    }
}
