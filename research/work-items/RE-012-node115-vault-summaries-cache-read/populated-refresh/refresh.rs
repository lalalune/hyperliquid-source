// SPDX-License-Identifier: MIT
use info_api::response::vault_summaries::*;

fn fields(rows: &[VaultSummary]) -> String {
    let mut result = vec![rows.len().to_string()];
    for r in rows {
        assert_eq!(r.relationship, VaultRelationship::Normal);
        let bytes: String = r
            .vault_address
            .iter()
            .chain(&r.leader)
            .map(|b| format!("{b:02x}"))
            .collect();
        result.push(format!(
            "{}:{}:{:016x}:{}:{}",
            r.name,
            r.create_time_millis,
            r.tvl.to_bits(),
            r.is_closed as u8,
            bytes
        ));
    }
    result.join(" ")
}

fn main() {
    for n in [1usize, 3, 4, 5, 11, 16] {
        let mut cache = VaultSummaryCache::from_startup_build(Vec::with_capacity(7));
        assert!(cache.refresh(n, || (0..n)
            .map(|i| {
                VaultSummary::from_source(
                    &VaultSummarySource {
                        name: &format!("v{i:03}"),
                        leader: [(i % 2) as u8; 20],
                        vault_address: [i as u8; 20],
                        create_time_millis: i as u64,
                        relationship: &VaultRelationship::Normal,
                        is_closed: i % 2 == 1,
                    },
                    (i as i64 - 3) * 1000001,
                )
            })
            .collect()));
        for cutoff in [0, (n - 1).max(1), n.max(2)] {
            for leader in [None, Some([0; 20]), Some([1; 20]), Some([2; 20])] {
                let rows = cache.get(leader.as_ref(), creation_cutoff(7200000 + cutoff as u64));
                println!("{} | {}", fields(cache.summaries()), fields(&rows));
            }
        }
    }
}
