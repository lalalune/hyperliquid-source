use node115_funding_read_reset::{FundingBatch, RateRead};
use std::collections::BTreeSet;

fn main() {
    let mut batch = FundingBatch::default();
    let exclusions = [BTreeSet::new()];
    for key in 0..=10_001 {
        let before = batch.missing_keys.capacity();
        let read = RateRead {
            row: 0,
            key,
            value: None,
        };
        batch.collect_reads(&[read], &exclusions);
        let len = batch.missing_keys.len();
        let cap = batch.missing_keys.capacity();
        assert_eq!(len, (key as usize + 1).min(10_000));
        if cap != before {
            println!("{len} {before} {cap}");
        }
    }
    assert!(batch.missing_keys.into_iter().eq(0..10_000));
}
