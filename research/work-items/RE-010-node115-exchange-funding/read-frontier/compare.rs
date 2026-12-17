use node115_funding_rate::Config;
use node115_funding_read_reset::{FundingBatch, KeyFault, Row};
use std::collections::{BTreeMap, BTreeSet};
use std::io::stdin;

fn main() {
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let g = args.next().unwrap();
        let n = args.next().unwrap();
        let rows: Vec<_> = [(0, 3), (g, n), (0, 2)]
            .into_iter()
            .enumerate()
            .map(|(i, (group_word, item_count))| Row {
                group_word,
                item_count,
                samples: BTreeMap::from([(0, vec![(i + 1) as f64 * 0.001])]),
            })
            .collect();
        let empty = BTreeMap::new();
        let configs = rows
            .iter()
            .map(|_| Config {
                baselines: &empty,
                correction_bounds: &empty,
                default_correction_bound: 0.,
                multipliers: &empty,
            })
            .collect::<Vec<_>>();
        let mut batch = FundingBatch::default();
        let (code, row, index) = match batch.read_into(&rows, &configs, &vec![BTreeSet::new(); 3]) {
            Ok(()) => (0, 0, 0),
            Err(KeyFault::Multiply { row }) => (1, row, 0),
            Err(KeyFault::Add { row, index }) => (2, row, index),
        };
        let r = batch.rates;
        for (k, v) in &r {
            println!("map {k} {}", v.to_bits());
        }
        print!(
            "{g} {n} : {code} {row} {index} {} {} {} {} {}",
            r.len(),
            r.keys().copied().fold(0, u64::wrapping_add),
            r[&0].to_bits(),
            r.keys().last().unwrap(),
            r.values().map(|v| v.to_bits()).fold(0, u64::wrapping_add)
        );
        for k in batch.missing_keys {
            print!(" {k}");
        }
        println!();
    }
}
