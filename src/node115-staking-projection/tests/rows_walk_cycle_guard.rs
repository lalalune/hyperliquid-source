use node115_staking_projection::profiles::vote::store::{pending_votes, InvalidStore};

fn tree_header(root: u64, height: u64, len: u64) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[0..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
    h[8..16].copy_from_slice(&root.to_le_bytes());
    h[16..24].copy_from_slice(&height.to_le_bytes());
    h[24..32].copy_from_slice(&len.to_le_bytes());
    h
}

fn epoch_node(parent: u64, edge: u16, n: u16, children: &[u64]) -> [u8; 0x280] {
    let mut node = [0u8; 0x280];
    node[0..8].copy_from_slice(&parent.to_le_bytes());
    node[0x218..0x21a].copy_from_slice(&edge.to_le_bytes());
    node[0x21a..0x21c].copy_from_slice(&n.to_le_bytes());
    for (i, &c) in children.iter().enumerate() {
        let off = 0x220 + i * 8;
        node[off..off + 8].copy_from_slice(&c.to_le_bytes());
    }
    node
}

#[test]
fn rows_walk_rejects_cyclic_and_inconsistent_backlinks() {
    // 1. Self-referential Epoch node (including height = 63, len = u64::MAX) must reject immediately.
    let self_loop = epoch_node(0, 0, 1, &[1, 1]);
    let header_small = tree_header(1, 2, 7);
    assert_eq!(
        pending_votes(&header_small, &[0u8; 32], |addr| (addr == 1).then_some(&self_loop[..])),
        Err(InvalidStore),
        "cyclic Epoch tree must be rejected with InvalidStore"
    );
    let header_max = tree_header(1, 63, u64::MAX);
    assert_eq!(
        pending_votes(&header_max, &[0u8; 32], |addr| (addr == 1).then_some(&self_loop[..])),
        Err(InvalidStore),
        "height=63 cyclic tree must fail immediately instead of recursing 2^64 times"
    );

    // 2. DAG revisit (children[0] and children[1] both point to leaf 2 whose edge is 0).
    let root = epoch_node(0, 0, 1, &[2, 2]);
    let leaf = epoch_node(1, 0, 1, &[]);
    let header_dag = tree_header(1, 1, 3);
    let dag_view = |addr: u64| match addr {
        1 => Some(&root[..]),
        2 => Some(&leaf[..]),
        _ => None,
    };
    assert_eq!(
        pending_votes(&header_dag, &[0u8; 32], dag_view),
        Err(InvalidStore),
        "DAG child with mismatched parent_idx must be rejected with InvalidStore"
    );

    // 3. Valid height-1 Epoch tree with consistent (parent, edge) backlinks still returns Ok(0).
    let valid_root = epoch_node(0, 0, 1, &[2, 3]);
    let left_leaf = epoch_node(1, 0, 1, &[]);
    let right_leaf = epoch_node(1, 1, 1, &[]);
    let valid_view = |addr: u64| match addr {
        1 => Some(&valid_root[..]),
        2 => Some(&left_leaf[..]),
        3 => Some(&right_leaf[..]),
        _ => None,
    };
    assert_eq!(pending_votes(&header_dag, &[0u8; 32], valid_view), Ok(0));
}
