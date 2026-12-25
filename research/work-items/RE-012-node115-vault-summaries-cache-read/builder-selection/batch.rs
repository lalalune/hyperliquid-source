// SPDX-License-Identifier: MIT
use vault_summaries_select::{select_vault_summaries, VaultRelationship::Parent, VaultSummary};
fn main() {
    let equities = [5i64, -15, (1 << 53) + 1, i64::MIN, i64::MAX, 0];
    let dates = [-1i64, 0, 999_999, 1_000_000, 1_999_999, 2_000_000];
    let batch: Vec<_> = equities
        .into_iter()
        .zip(dates)
        .enumerate()
        .map(|(i, (value, ns))| {
            let child_addresses = (0..12u8)
                .map(|k| std::array::from_fn(|j| if j % 2 == 0 { (j / 2) as u8 } else { k }))
                .collect();
            VaultSummary {
                name: format!("row{i}"),
                leader: [i as u8 % 2; 20],
                vault_address: [i as u8; 20],
                is_closed: i % 2 == 1,
                tvl: value as f64 / 1_000_000.,
                create_time_millis: ns.max(0) as u64 / 1_000_000,
                relationship: Parent { child_addresses },
            }
        })
        .collect();
    for now in [7_199_999u64, 7_200_000, 7_200_001, 7_200_002, 7_200_003] {
        let cutoff = now.saturating_sub(7_200_000);
        for leader in [None, Some([0; 20]), Some([1; 20])] {
            let selected = select_vault_summaries(&batch, &leader, &cutoff);
            print!("{cutoff} {} {}", selected.len(), selected.capacity());
            for s in selected {
                let Parent { child_addresses } = s.relationship else {
                    panic!()
                };
                print!(
                    " {}:{}:{:016x}:{}:{}",
                    s.name,
                    s.create_time_millis,
                    s.tvl.to_bits(),
                    s.is_closed as u8,
                    child_addresses.len()
                );
                for key in child_addresses {
                    for byte in key {
                        print!("{byte:02x}");
                    }
                }
            }
            println!();
        }
    }
}
