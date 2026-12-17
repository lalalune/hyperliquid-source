//! Adversarial and #115 boundary tests for `node115-bulk-path-tree`.
use node115_bulk_path_tree::{OutOfOrder, PathTree};

#[test]
fn empty_and_singleton_trees() {
    let empty = PathTree::from_sorted(Vec::new()).unwrap();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.last(), None);
    let mut visited = 0usize;
    empty.visit(|_| visited += 1);
    assert_eq!(visited, 0);

    let one = PathTree::from_sorted(vec!["only".to_string()]).unwrap();
    assert!(!one.is_empty());
    assert_eq!(one.len(), 1);
    assert_eq!(one.last(), Some("only"));
}

#[test]
fn rejects_out_of_order_at_all_positions() {
    assert_eq!(
        PathTree::from_sorted(vec!["b".into(), "a".into()]).unwrap_err(),
        OutOfOrder
    );
    assert_eq!(
        PathTree::from_sorted(vec!["a".into(), "c".into(), "b".into(), "d".into()]).unwrap_err(),
        OutOfOrder
    );
    let mut almost: Vec<String> = (0..200).map(|i| format!("k{i:04}")).collect();
    almost.push("k0000".into());
    assert_eq!(PathTree::from_sorted(almost).unwrap_err(), OutOfOrder);
}

#[test]
fn deduplicates_runs_across_node_split_boundaries() {
    let mut input = Vec::new();
    for i in 0..160 {
        let s = format!("p/{i:04}");
        input.push(s.clone());
        if i % 11 == 0 || i == 159 {
            input.push(s);
        }
    }
    let tree = PathTree::from_sorted(input).unwrap();
    assert_eq!(tree.len(), 160);
    assert_eq!(tree.last(), Some("p/0159"));
    let mut out = Vec::new();
    tree.visit(|k| out.push(k.to_owned()));
    assert_eq!(out.len(), 160);
    assert!(out.windows(2).all(|w| w[0] < w[1]));
}
