// SPDX-License-Identifier: MIT
//! Observe only the reconstructed Rust, using synthetic records.
use vault_summaries_select::{select_vault_summaries, VaultRelationship, VaultSummary};

fn main() {
    let records: Vec<_> = (0u8..35)
        .map(|i| {
            let mut leader = [0; 20];
            leader[19] = i % 2;
            let relationship = match i % 4 {
                0 => VaultRelationship::Normal,
                1 => VaultRelationship::Child,
                _ => VaultRelationship::Parent {
                    child_addresses: if i % 4 == 2 {
                        Default::default()
                    } else {
                        (0..9).map(|j| [j; 20]).collect()
                    },
                },
            };
            VaultSummary {
                name: format!("v{i}"),
                vault_address: [i; 20],
                leader,
                tvl: i as f64 + 0.5,
                is_closed: i % 2 == 1,
                relationship,
                create_time_millis: u64::MAX - u64::from(i),
            }
        })
        .collect();
    for (mode, leader, cutoff) in [
        ("all", None, 0),
        ("inclusive", None, u64::MAX - 8),
        ("leader", Some([0; 20]), u64::MAX),
    ] {
        for n in 0..=records.len() {
            let result = select_vault_summaries(&records[..n], &leader, &cutoff);
            print!("{mode} {n} {}", result.capacity());
            for row in &result {
                let i = row.vault_address[0] as usize;
                let original = &records[i];
                assert_eq!(row.name, original.name);
                assert_ne!(row.name.as_ptr(), original.name.as_ptr());
                assert_eq!(row.tvl.to_bits(), original.tvl.to_bits());
                assert_eq!(row.is_closed, original.is_closed);
                assert_eq!(row.create_time_millis, original.create_time_millis);
                assert_eq!(row.leader, original.leader);
                assert_eq!(row.vault_address, original.vault_address);
                match (&row.relationship, &original.relationship) {
                    (VaultRelationship::Normal, VaultRelationship::Normal)
                    | (VaultRelationship::Child, VaultRelationship::Child) => {}
                    (
                        VaultRelationship::Parent { child_addresses: a },
                        VaultRelationship::Parent { child_addresses: b },
                    ) => assert_eq!(a, b),
                    _ => panic!("relationship changed"),
                }
                print!(" {i}");
            }
            println!();
        }
    }
}
