use node115_peer_queue::{append_rows, selection::Rows};
use std::collections::{BTreeMap, VecDeque};

#[test]
fn empty_input_and_empty_selection_take_different_paths() {
    let mut queue = VecDeque::from([[8; 4]]);
    let mut ring = VecDeque::new();
    let mut tree = BTreeMap::new();
    assert_eq!(append_rows(&mut queue, Rows::Ring(ring.iter())), None);
    assert_eq!(append_rows(&mut queue, Rows::Tree(tree.iter())), None);
    ring.push_back(([1; 4], (9, false)));
    for i in 0..65 {
        tree.insert([i; 4], (7, false));
    }
    assert_eq!(append_rows(&mut queue, Rows::Ring(ring.iter())), Some(0));
    assert_eq!(append_rows(&mut queue, Rows::Tree(tree.iter())), Some(0));
    assert_eq!(queue, [[8; 4]]);
}

#[test]
fn wrapped_destination_keeps_order_and_duplicate_keys() {
    let mut queue = VecDeque::with_capacity(4);
    queue.extend([[1; 4], [2; 4], [3; 4], [4; 4]]);
    queue.drain(..3);
    queue.push_back([5; 4]);
    assert!(!queue.as_slices().1.is_empty());
    let ring = VecDeque::from([
        ([4; 4], (0, true)),
        ([5; 4], (1, false)),
        ([6; 4], (0, true)),
    ]);
    let tree: BTreeMap<_, _> = (0..65).rev().map(|i| ([i; 4], (9, i % 32 == 0))).collect();
    assert_eq!(append_rows(&mut queue, Rows::Ring(ring.iter())), Some(2));
    assert_eq!(append_rows(&mut queue, Rows::Tree(tree.iter())), Some(3));
    assert_eq!(
        queue,
        [[4; 4], [5; 4], [4; 4], [6; 4], [0; 4], [32; 4], [64; 4]]
    );
}
