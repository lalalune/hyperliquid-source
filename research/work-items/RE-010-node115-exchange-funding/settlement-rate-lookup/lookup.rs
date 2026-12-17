use node115_funding_read_reset::{FundingBatch, RateRead};
use std::collections::BTreeSet;
fn main() {
    for n in [0, 1, 2, 7, 31, 32, 63, 64, 65, 143, 1727] {
        let mut batch = FundingBatch::default();
        let reads: Vec<_> = (0..n)
            .rev()
            .map(|i| {
                let key = 2 * i + 1;
                let value = match i % 5 {
                    0 => None,
                    1 => Some(-0.0),
                    2 => Some(f64::from_bits(0x7ff8000000000000 | key)),
                    _ => Some(i as f64 / 128.0),
                };
                RateRead { row: 0, key, value }
            })
            .collect();
        batch.collect_reads(&reads, &[BTreeSet::new()]);
        for key in (0..=2 * n).chain([u64::MAX]) {
            let bits = batch.rates.get(&key).map_or(-1, |v| v.to_bits() as i128);
            println!("{n} {key} {bits}");
        }
    }
}
