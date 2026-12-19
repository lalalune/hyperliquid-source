use node115_staking_projection::project_descriptor;

fn descriptor(root: u64, height: u64, count: u64) -> [u8; 72] {
    let mut d = [0u8; 72];
    d[0..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
    d[8..16].copy_from_slice(&root.to_le_bytes());
    d[16..24].copy_from_slice(&height.to_le_bytes());
    d[24..32].copy_from_slice(&count.to_le_bytes());
    d
}

fn weight_node(parent: u64, edge: u16, values: &[u64], children: &[u64]) -> [u8; 0x1a0] {
    let mut n = [0u8; 0x1a0];
    n[0..8].copy_from_slice(&parent.to_le_bytes());
    for (i, &v) in values.iter().enumerate() {
        let off = 8 + i * 8;
        n[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
    n[0x13c..0x13e].copy_from_slice(&edge.to_le_bytes());
    n[0x13e..0x140].copy_from_slice(&(values.len() as u16).to_le_bytes());
    for (i, &c) in children.iter().enumerate() {
        let off = 0x140 + i * 8;
        n[off..off + 8].copy_from_slice(&c.to_le_bytes());
    }
    n
}

#[test]
fn walk_tree_rejects_unbounded_height_and_inconsistent_parent_edge_links() {
    // 1. height > 63 with self-looping root must be rejected (returns None, never traverses 64+ levels).
    let self_loop = weight_node(1, 0, &[7], &[1, 1]);
    let d_tall = descriptor(1, 64, 1);
    assert!(
        project_descriptor(&d_tall, |addr| (addr == 1).then_some(&self_loop[..])).is_none(),
        "height > 63 and cyclic root parent must be rejected"
    );
    let d_unbounded = descriptor(1, u64::MAX, 1);
    assert!(
        project_descriptor(&d_unbounded, |addr| (addr == 1).then_some(&self_loop[..])).is_none(),
        "u64::MAX height must be rejected immediately without looping"
    );

    // 2. DAG revisit (children[0] and children[1] both point to leaf 2 whose edge is 0) must be rejected.
    let dag_root = weight_node(0, 0, &[10], &[2, 2]);
    let dag_leaf = weight_node(1, 0, &[5], &[]);
    let d_dag = descriptor(1, 1, u64::MAX);
    let dag_view = |addr: u64| match addr {
        1 => Some(&dag_root[..]),
        2 => Some(&dag_leaf[..]),
        _ => None,
    };
    assert!(
        project_descriptor(&d_dag, dag_view).is_none(),
        "DAG child whose edge backlink disagrees with descent edge must be rejected"
    );

    // 3. Valid height-1 tree with consistent (parent, edge) backlinks still projects accurately.
    let valid_root = weight_node(0, 0, &[10], &[2, 3]);
    let left_leaf = weight_node(1, 0, &[5], &[]);
    let right_leaf = weight_node(1, 1, &[8], &[]);
    let d_valid = descriptor(1, 1, 3);
    let valid_view = |addr: u64| match addr {
        1 => Some(&valid_root[..]),
        2 => Some(&left_leaf[..]),
        3 => Some(&right_leaf[..]),
        _ => None,
    };
    assert_eq!(project_descriptor(&d_valid, valid_view).unwrap().total, 23);
}
