use node115_staking_projection::{
    profile_insert::insert,
    profiles::{locate, Entry},
    ProjectedRow,
};

fn row(total: u64) -> ProjectedRow {
    ProjectedRow {
        total,
        first: [0; 20],
        second: [0; 20],
    }
}

fn header(root: u64, height: u64, len: u64) -> [u8; 24] {
    let mut h = [0u8; 24];
    h[0..8].copy_from_slice(&root.to_le_bytes());
    h[8..16].copy_from_slice(&height.to_le_bytes());
    h[16..24].copy_from_slice(&len.to_le_bytes());
    h
}

fn node(parent: u64, edge: u16, keys: &[ProjectedRow], children: &[u64]) -> [u8; 0x280] {
    let mut n = [0u8; 0x280];
    for (i, k) in keys.iter().enumerate() {
        n[48 * i..48 * (i + 1)].copy_from_slice(&k.to_bytes());
    }
    n[0x210..0x218].copy_from_slice(&parent.to_le_bytes());
    n[0x218..0x21a].copy_from_slice(&edge.to_le_bytes());
    n[0x21a..0x21c].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    for (i, &c) in children.iter().enumerate() {
        n[0x220 + 8 * i..0x228 + 8 * i].copy_from_slice(&c.to_le_bytes());
    }
    n
}

#[test]
fn locate_rejects_unbounded_height_cycles_and_bad_backlinks() {
    let self_loop = node(0, 0, &[], &[8]);

    // 1. height > 63 must be rejected instead of descending 65+ levels.
    assert_eq!(
        locate(&header(8, 64, 0), row(1), |a| (a == 8).then_some(&self_loop[..])),
        None
    );

    // 2. height = 1 self-loop must be rejected and must not let insert() mutate the root node.
    let mut h1 = header(8, 1, 0);
    let mut arena = self_loop;
    assert_eq!(insert(&mut h1, &mut arena, 8, None, row(1)), None);
    assert_eq!(arena, self_loop);

    // 3. DAG child with mismatched edge backlink (descending edge 1 into leaf with edge 0).
    let dag_root = node(0, 0, &[row(10)], &[16, 16]);
    let dag_leaf = node(8, 0, &[], &[]);
    assert_eq!(
        locate(&header(8, 1, 1), row(20), |a| match a {
            8 => Some(&dag_root[..]),
            16 => Some(&dag_leaf[..]),
            _ => None,
        }),
        None
    );

    // 4. Non-zero parent on root node must be rejected.
    let bad_root = node(99, 0, &[], &[]);
    assert_eq!(
        locate(&header(8, 0, 0), row(1), |a| (a == 8).then_some(&bad_root[..])),
        None
    );

    // 5. u64::MAX height must reject immediately instead of hanging.
    assert_eq!(
        locate(&header(8, u64::MAX, 0), row(1), |a| (a == 8).then_some(&self_loop[..])),
        None
    );

    // 6. Valid height-1 tree with consistent backlinks still locates accurately.
    let valid_root = node(0, 0, &[row(10)], &[16, 24]);
    let left_leaf = node(8, 0, &[], &[]);
    let right_leaf = node(8, 1, &[], &[]);
    let view = |a: u64| match a {
        8 => Some(&valid_root[..]),
        16 => Some(&left_leaf[..]),
        24 => Some(&right_leaf[..]),
        _ => None,
    };
    assert_eq!(
        locate(&header(8, 1, 1), row(5), view),
        Some(Entry::Vacant { leaf: 16, index: 0 })
    );
    assert_eq!(locate(&header(8, 1, 1), row(10), view), Some(Entry::Duplicate));
    assert_eq!(
        locate(&header(8, 1, 1), row(20), view),
        Some(Entry::Vacant { leaf: 24, index: 0 })
    );
}
