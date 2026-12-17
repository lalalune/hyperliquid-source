// SPDX-License-Identifier: MIT
//! Target-grounded boundary and multi-level traversal tests for `node115-tree-next`
//! (Node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_tree_next::{advance, Node, Outcome, State};

fn k(b: u8) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0] = b;
    out
}

fn build_two_level_tree() -> Vec<Node> {
    // Root (idx 0): 1 key [20], children [1 (left leaf), 2 (right leaf)]
    // Left leaf (idx 1): keys [10, 15], parent 0, parent_edge 0
    // Right leaf (idx 2): keys [30], parent 0, parent_edge 1
    vec![
        Node {
            parent: None,
            parent_edge: 0,
            keys: vec![k(20)],
            values: vec![200],
            children: vec![1, 2],
        },
        Node {
            parent: Some(0),
            parent_edge: 0,
            keys: vec![k(10), k(15)],
            values: vec![100, 150],
            children: vec![],
        },
        Node {
            parent: Some(0),
            parent_edge: 1,
            keys: vec![k(30)],
            values: vec![300],
            children: vec![],
        },
    ]
}

#[test]
fn empty_remaining_count_returns_empty_without_mutating_state() {
    let nodes = build_two_level_tree();
    let mut st = State { words: [1, 0, 1, 1, 0, 0, 0, 0, 0] };
    assert_eq!(advance(&nodes, &mut st), Outcome::Empty);
    assert_eq!(st.words, [1, 0, 1, 1, 0, 0, 0, 0, 0]);
}

#[test]
fn non_one_low_tag_decrements_remaining_and_hits_tag_boundary() {
    let nodes = build_two_level_tree();
    // Upper 32 bits nonzero, lower 32 bits == 0 -> TagBoundary.
    let mut st = State { words: [1u64 << 32, 0, 1, 1, 0, 0, 0, 0, 3] };
    assert_eq!(advance(&nodes, &mut st), Outcome::TagBoundary);
    assert_eq!(st.words[8], 2);

    // Lower 32 bits == 1 even with upper 32 bits set passes the u32 tag check.
    let mut st_hi = State { words: [(5u64 << 32) | 1, 0, 1, 1, 0, 0, 0, 0, 1] };
    assert_eq!(
        advance(&nodes, &mut st_hi),
        Outcome::Item { node: 1, index: 0 }
    );
}

#[test]
fn full_in_order_traversal_across_internal_and_leaf_nodes() {
    let nodes = build_two_level_tree();
    // Uninitialized cursor: words[0]=1, words[1]=0, words[2]=root(1-based)=1, words[3]=height=1, words[8]=4 items.
    let mut st = State { words: [1, 0, 1, 1, 0, 0, 0, 0, 4] };

    assert_eq!(advance(&nodes, &mut st), Outcome::Item { node: 1, index: 0 });
    assert_eq!(advance(&nodes, &mut st), Outcome::Item { node: 1, index: 1 });
    // Ascends from left leaf (idx 1) to root (idx 0, edge 0) and positions next at right leaf (idx 2, index 0).
    assert_eq!(advance(&nodes, &mut st), Outcome::Item { node: 0, index: 0 });
    assert_eq!(advance(&nodes, &mut st), Outcome::Item { node: 2, index: 0 });
    assert_eq!(advance(&nodes, &mut st), Outcome::Empty);
}

#[test]
fn parent_boundary_when_ascending_past_root() {
    let nodes = build_two_level_tree();
    // Cursor at right leaf (1-based node=3), index=1 == keys.len(), parent edge=1 == root.keys.len(), root has no parent.
    let mut st = State { words: [1, 3, 0, 1, 0, 0, 0, 0, 2] };
    assert_eq!(advance(&nodes, &mut st), Outcome::ParentBoundary);
    assert_eq!(st.words[8], 1);
}
