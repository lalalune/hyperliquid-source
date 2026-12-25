// SPDX-License-Identifier: MIT
use vault_summaries_select::{select_vault_summaries, VaultRelationship::Parent, VaultSummary};

fn main() {
    for n in [0u16, 1, 11, 12, 143, 215] {
        let child_addresses = (0..n)
            .rev()
            .map(|i| {
                let mut key = [0; 20];
                for j in 0..10 {
                    key[2 * j..2 * j + 2].copy_from_slice(&(i + j as u16 * 256).to_be_bytes());
                }
                key
            })
            .collect();
        let input = [VaultSummary {
            name: "parent".into(),
            leader: [3; 20],
            vault_address: [7; 20],
            is_closed: false,
            tvl: -0.0,
            create_time_millis: 4,
            relationship: Parent { child_addresses },
        }];
        for leader in [None, Some([3; 20]), Some([4; 20])] {
            let result = select_vault_summaries(&input, &leader, &4);
            print!("{n} {}", result.len());
            for row in result {
                let Parent { child_addresses } = row.relationship else {
                    panic!()
                };
                print!(" {}", child_addresses.len());
                for key in child_addresses {
                    print!(" ");
                    for byte in key {
                        print!("{byte:02x}");
                    }
                }
            }
            println!();
        }
    }
}
