use node115_vault_weight_update::{MembershipSite, Movement};

fn make_ledger(root: u64, height: u64) -> Vec<u8> {
    let mut ledger = vec![0u8; 0x138];
    ledger[0x128..0x130].copy_from_slice(&root.to_le_bytes());
    ledger[0x130..0x138].copy_from_slice(&height.to_le_bytes());
    ledger
}

fn make_node(parent: u64, parent_idx: u16, keys: &[[u8; 20]], children: &[u64]) -> Vec<u8> {
    let mut node = vec![0u8; 0x148];
    node[0..8].copy_from_slice(&parent.to_le_bytes());
    for (i, k) in keys.iter().enumerate() {
        node[8 + i * 20..8 + (i + 1) * 20].copy_from_slice(k);
    }
    node[0xe4..0xe6].copy_from_slice(&parent_idx.to_le_bytes());
    node[0xe6..0xe8].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    for (i, &c) in children.iter().enumerate() {
        node[0xe8 + i * 8..0xf0 + i * 8].copy_from_slice(&c.to_le_bytes());
    }
    node
}

#[test]
fn membership_site_rejects_unbounded_height_and_corrupt_backlinks() {
    let valid_root = make_node(0, 0, &[[5; 20]], &[2, 3]);
    let valid_leaf = make_node(1, 0, &[[2; 20]], &[]);
    let ledger = make_ledger(1, 1);

    assert_eq!(
        Movement::Credit([3; 20], 1).membership_site(&ledger, |ptr| match ptr {
            1 => Some(valid_root.as_slice()),
            2 => Some(valid_leaf.as_slice()),
            _ => None,
        }),
        Some(MembershipSite::Vacant { leaf: 2, slot: 1 })
    );

    // 1. Unbounded height (u64::MAX) must fail immediately without touching nodes.
    let huge_ledger = make_ledger(1, u64::MAX);
    let self_loop = make_node(0, 0, &[[5; 20]], &[1, 1]);
    let mut visits = 0usize;
    let res = Movement::Credit([3; 20], 1).membership_site(&huge_ledger, |_| {
        visits += 1;
        assert!(visits <= 64, "unbounded loop on height = u64::MAX");
        Some(self_loop.as_slice())
    });
    assert_eq!(res, None);
    assert_eq!(visits, 0);

    // 2. Non-zero root parent must be rejected.
    let bad_root_parent = make_node(99, 0, &[[5; 20]], &[2, 3]);
    assert_eq!(
        Movement::Credit([3; 20], 1).membership_site(&ledger, |ptr| match ptr {
            1 => Some(bad_root_parent.as_slice()),
            2 => Some(valid_leaf.as_slice()),
            _ => None,
        }),
        None
    );

    // 3. Mismatched child parent pointer must be rejected.
    let bad_child_parent = make_node(99, 0, &[[2; 20]], &[]);
    assert_eq!(
        Movement::Credit([3; 20], 1).membership_site(&ledger, |ptr| match ptr {
            1 => Some(valid_root.as_slice()),
            2 => Some(bad_child_parent.as_slice()),
            _ => None,
        }),
        None
    );

    // 4. Mismatched child parent_idx (descended via slot 0, claims slot 1) must be rejected.
    let bad_child_slot = make_node(1, 1, &[[2; 20]], &[]);
    assert_eq!(
        Movement::Credit([3; 20], 1).membership_site(&ledger, |ptr| match ptr {
            1 => Some(valid_root.as_slice()),
            2 => Some(bad_child_slot.as_slice()),
            _ => None,
        }),
        None
    );

    // 5. Self-loop child (root.child[0] == root) must be rejected.
    assert_eq!(
        Movement::Credit([3; 20], 1).membership_site(&ledger, |_| Some(self_loop.as_slice())),
        None
    );
}

#[test]
fn full_root_requires_both_allocations_before_mutation() {
    let mut ledger = make_ledger(1, 0);
    ledger.extend_from_slice(&11u64.to_le_bytes());
    let keys: Vec<_> = (1..=11).map(|k| [2 * k; 20]).collect();
    let mut nodes = std::collections::BTreeMap::from([
        (1, make_node(0, 0, &keys, &[])),
        (2, vec![0xa5; 232]),
        (3, vec![0xa5; 327]),
    ]);
    let before = (ledger.clone(), nodes.clone());
    let movement = Movement::Debit([11; 20], 3);
    for spare in [&[2][..], &[2, 2], &[2, 3]] {
        assert_eq!(
            movement.insert_membership(&mut ledger, &mut nodes, spare),
            None
        );
        assert_eq!((&ledger, &nodes), (&before.0, &before.1));
    }
    nodes.get_mut(&3).unwrap().push(0xa5);
    assert_eq!(
        movement.insert_membership(&mut ledger, &mut nodes, &[2, 3]),
        Some(true)
    );
    for key in keys.into_iter().chain([[11; 20]]) {
        let repeat = Movement::Credit(key, 0);
        assert_eq!(
            repeat.insert_membership(&mut ledger, &mut nodes, &[]),
            Some(false)
        );
    }
    assert_eq!(&ledger[0x138..], &12u64.to_le_bytes());
}
