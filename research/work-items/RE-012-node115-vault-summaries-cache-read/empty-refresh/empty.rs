// SPDX-License-Identifier: MIT
use info_api::response::vault_summaries::{VaultSummary, VaultSummaryCache};

fn main() {
    for n in [1, 2, 6, 17, 32, 255] {
        let mut rows = Vec::with_capacity(n + 7);
        for i in 0..n {
            let mut name = String::with_capacity(9 + i % 7);
            name.push_str("old");
            rows.push(VaultSummary {
                name,
                vault_address: [0; 20],
                leader: [0; 20],
                tvl: 0.,
                is_closed: false,
                relationship: Default::default(),
                create_time_millis: 0,
            });
        }
        let mut cache = VaultSummaryCache::from_startup_build(rows);
        let changed = cache.refresh(0, Vec::new) as usize;
        let length = cache.len();
        let again = cache.refresh(0, || unreachable!()) as usize;
        println!("{n} {changed} {length} {again}");
    }
}
