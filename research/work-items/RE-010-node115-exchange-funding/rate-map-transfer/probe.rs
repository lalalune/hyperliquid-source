#[allow(dead_code)]
#[path = "../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use node115_funding_read_reset::{FundingBatch, RateRead};
use std::collections::BTreeSet;

fn main() {
    assert_eq!(size_of::<L1Map<u64, f64>>(), 32);
    for order in [1, 127, 53] {
        let mut batch = FundingBatch::default();
        let mut map = L1Map::new();
        let mut checks = 0;
        for i in 0..128 {
            let key = (i * order) % 128;
            for (j, value) in [
                Some(-0.0),
                None,
                Some(f64::from_bits(0x7ff8000000000000 | key)),
            ]
            .into_iter()
            .enumerate()
            {
                batch.collect_reads(&[RateRead { row: 0, key, value }], &[BTreeSet::new()]);
                let old = map.insert(key, value.unwrap_or_default());
                assert_eq!(old.map(f64::to_bits), [None, Some(1 << 63), Some(0)][j]);
                assert_eq!(map.len(), i as usize + 1);
                assert_eq!(map.is_large(), i >= 64);
                assert!(
                    map.iter()
                        .map(|(&k, v)| (k, v.to_bits()))
                        .eq(batch.rates.iter().map(|(&k, v)| (k, v.to_bits())))
                );
                checks += map.len();
                if (62..=64).contains(&i) {
                    println!(
                        "step={order} key={key} write={j} len={} tree={}",
                        map.len(),
                        map.is_large()
                    );
                }
            }
        }
        println!("step={order} writes=384 compared={checks}");
    }
}
