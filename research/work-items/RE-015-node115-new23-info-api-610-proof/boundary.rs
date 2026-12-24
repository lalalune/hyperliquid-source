// SPDX-License-Identifier: MIT
use vault_summaries_select::{select_vault_summaries, VaultRelationship, VaultSummary};

fn main() {
    let leader = [7; 20];
    let mut rows = Vec::new();
    for time in [0, u64::MAX - 1, u64::MAX] {
        rows.push(VaultSummary {
            name: format!("vault-{time}"),
            vault_address: [0; 20],
            leader,
            tvl: 1.0,
            is_closed: false,
            relationship: VaultRelationship::Parent {
                child_addresses: (0..24).map(|i| [i; 20]).collect(),
            },
            create_time_millis: time,
        });
    }
    rows[2].leader[19] ^= 1;
    let at_limit = select_vault_summaries(&rows, &None, &u64::MAX);
    assert_eq!(at_limit.len(), 1);
    assert_eq!(at_limit[0].create_time_millis, u64::MAX);
    let selected = select_vault_summaries(&rows, &Some(leader), &u64::MAX);
    assert_eq!(selected.len(), 2);
    assert_eq!(selected[0].create_time_millis, 0);
    assert_eq!(selected[1].create_time_millis, u64::MAX - 1);
    rows[0].name.clear();
    let VaultRelationship::Parent { child_addresses } = &mut rows[0].relationship else {
        panic!()
    };
    child_addresses.clear();
    drop(rows);
    assert_eq!(selected[0].name, "vault-0");
    let VaultRelationship::Parent { child_addresses } = &selected[0].relationship else {
        panic!()
    };
    assert!(child_addresses.iter().copied().eq((0..24).map(|i| [i; 20])));
    println!("Rust PASS max cutoff inclusive, leader byte 19, ordered bypass, owned name and 24 children");
}
