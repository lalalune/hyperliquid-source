use node115_funding_rate::Config;
use node115_funding_read_reset::{DistributionStop, KeyFault, PairMismatch, Row, distribute_to};
use std::collections::{BTreeMap, BTreeSet};
use std::io::stdin;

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
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace().map(|v| v.parse::<usize>().unwrap());
        let a = args.next().unwrap();
        let b = args.next().unwrap();
        let stop = args.next().unwrap();
        let mut rows = [build(7, 7, 0.0001), build(3, 4, -0.001)];
        let buffers: Vec<_> = rows
            .iter()
            .flat_map(|r| r.samples.values().map(|v| (v.as_ptr(), v.capacity())))
            .collect();
        print!("{a} {b} {stop}");
        let mut ledgers = [0, 1];
        let result = distribute_to(
            &mut rows[..a],
            &configs[..a.min(b)],
            &exclusions[..a.min(b)],
            &mut ledgers[..b],
            |stage| {
                print!(
                    " {}",
                    match stage {
                        PairMismatch::BeforeRead => "read",
                        PairMismatch::BeforeSettlement => "settle",
                    }
                )
            },
            |row, ledger, rates| {
                assert_eq!(row, *ledger);
                if row == 0 {
                    print!(" :");
                }
                print!(" {row}");
                for (i, (&k, v)) in rates.iter().enumerate() {
                    assert_eq!(k, i as u64);
                    print!(" {}", v.to_bits());
                }
                if row == stop { Err(17) } else { Ok(()) }
            },
        );
        assert_eq!(
            result,
            if stop < a.min(b) {
                Err(DistributionStop::Settlement {
                    row: stop,
                    error: 17,
                })
            } else {
                Ok(())
            }
        );
        if a.min(b) == 0 {
            print!(" :");
        }
        print!(" lengths");
        let mut it = buffers.into_iter();
        for row in &rows {
            for v in row.samples.values() {
                assert_eq!(it.next(), Some((v.as_ptr(), v.capacity())));
                print!(" {}", v.len());
            }
        }
        assert_eq!(it.next(), None);
        println!();
    }
    let mut rows = [build(7, 1, 0.01), build(3, 1, 0.02)];
    rows[1].group_word = u64::MAX;
    assert_eq!(
        distribute_to(
            &mut rows,
            &configs,
            &exclusions,
            &mut [(); 3],
            |stage| assert_eq!(stage, PairMismatch::BeforeRead),
            |_, _, _| -> Result<(), ()> { panic!("early settlement") }
        ),
        Err(DistributionStop::Read(KeyFault::Multiply { row: 1 }))
    );
    assert!(
        rows.iter()
            .all(|r| r.samples.values().all(|v| !v.is_empty()))
    );
}
