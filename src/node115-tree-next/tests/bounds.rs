use node115_tree_next::{advance, Node, Outcome, State};

fn leaf() -> Node {
    Node {
        parent: None,
        parent_edge: 0,
        keys: vec![[1; 20]],
        values: vec![1],
        children: vec![],
    }
}

#[test]
fn zero_and_oob_node_handles_return_parent_boundary() {
    let nodes = [leaf()];
    let mut s_zero = State { words: [1, 0, 0, 0, 0, 0, 0, 0, 1] };
    assert_eq!(advance(&nodes, &mut s_zero), Outcome::ParentBoundary);

    let mut s_oob = State { words: [1, 5, 0, 0, 0, 0, 0, 0, 1] };
    assert_eq!(advance(&nodes, &mut s_oob), Outcome::ParentBoundary);

    let bad_parent = [Node {
        parent: Some(99),
        parent_edge: 0,
        keys: vec![],
        values: vec![],
        children: vec![],
    }];
    let mut s_parent = State { words: [1, 1, 0, 0, 0, 0, 0, 0, 1] };
    assert_eq!(advance(&bad_parent, &mut s_parent), Outcome::ParentBoundary);
}

#[test]
fn ascent_height_overflow_and_parent_cycle_return_parent_boundary() {
    let tree = [
        Node {
            parent: None,
            parent_edge: 0,
            keys: vec![[2; 20]],
            values: vec![2],
            children: vec![1, 1],
        },
        Node {
            parent: Some(0),
            parent_edge: 0,
            keys: vec![[1; 20]],
            values: vec![1],
            children: vec![],
        },
    ];
    let mut s_ovf = State { words: [1, 2, u64::MAX, 1, 0, 0, 0, 0, 1] };
    assert_eq!(advance(&tree, &mut s_ovf), Outcome::ParentBoundary);

    let cyclic = [Node {
        parent: Some(0),
        parent_edge: 0,
        keys: vec![],
        values: vec![],
        children: vec![],
    }];
    let mut s_cyc = State { words: [1, 1, 0, 0, 0, 0, 0, 0, 1] };
    assert_eq!(advance(&cyclic, &mut s_cyc), Outcome::ParentBoundary);
}

#[test]
fn descent_depth_bounds_and_missing_children_return_parent_boundary() {
    let nodes = [leaf()];
    let mut s_lazy_oob = State { words: [1, 0, 1, 1, 0, 0, 0, 0, 1] };
    assert_eq!(advance(&nodes, &mut s_lazy_oob), Outcome::ParentBoundary);

    let cyc = [Node {
        parent: None,
        parent_edge: 0,
        keys: vec![[1; 20]],
        values: vec![1],
        children: vec![0, 0],
    }];
    let mut s_lazy_hang = State { words: [1, 0, 1, u64::MAX, 0, 0, 0, 0, 1] };
    assert_eq!(advance(&cyc, &mut s_lazy_hang), Outcome::ParentBoundary);

    let mut s_child_oob = State { words: [1, 1, 1, 0, 0, 0, 0, 0, 1] };
    assert_eq!(advance(&nodes, &mut s_child_oob), Outcome::ParentBoundary);

    let mut s_child_hang = State { words: [1, 1, u64::MAX, 0, 0, 0, 0, 0, 1] };
    assert_eq!(advance(&cyc, &mut s_child_hang), Outcome::ParentBoundary);
}
