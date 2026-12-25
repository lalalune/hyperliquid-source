// SPDX-License-Identifier: MIT
use info_api::response::vault_summaries::{VaultSummary, VaultSummaryCache};

fn main() {
    let record = VaultSummary {
        name: String::new(),
        vault_address: [0; 20],
        leader: [0; 20],
        tvl: 0.,
        is_closed: false,
        relationship: Default::default(),
        create_time_millis: 0,
    };
    for cached in [0usize, 1, 6, 17, 255] {
        for live in [
            cached,
            cached.wrapping_sub(1),
            cached + 1,
            cached + (1 << 32),
            usize::MAX - 1,
        ] {
            let mut rows = Vec::with_capacity(cached + 7);
            rows.resize(cached, record.clone());
            let mut cache = VaultSummaryCache::from_startup_build(rows);
            let mut calls = 0;
            let changed = cache.refresh(live, || {
                calls += 1;
                Vec::new()
            });
            assert_eq!(changed as usize, calls);
            println!("{cached} {live} {calls}");
        }
    }
}
