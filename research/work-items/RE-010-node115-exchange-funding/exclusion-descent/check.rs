use node115_funding_read_reset::{FundingBatch, RateRead};
use std::collections::BTreeSet;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let set: BTreeSet<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let mut batch = FundingBatch::default();
        let reads: Vec<_> = (0..=10001)
            .chain([u64::MAX])
            .map(|key| RateRead {
                row: 0,
                key,
                value: None,
            })
            .collect();
        batch.collect_reads(&reads, &[set]);
        assert_eq!(batch.rates.len(), reads.len());
        let missing: BTreeSet<_> = batch.missing_keys.iter().copied().collect();
        assert_eq!(missing.len(), batch.missing_keys.len());
        for read in reads {
            assert_eq!(batch.rates[&read.key].to_bits(), 0);
            print!("{}", u8::from(missing.contains(&read.key)));
        }
        println!();
    }
}
