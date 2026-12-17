use node115_digest_vote_admission::{Voter, support::replace_tree_hit};
use std::collections::BTreeMap;

#[test]
fn exact_hit_only_and_invalid_paths_do_not_write() {
    for (keys, count, edges, voter) in [
        (0x320, 0x3fe, 0x400, Voter::Key20([1; 20])),
        (0, 0x482, 0x488, Voter::Key32([1; 32])),
    ] {
        let mut node = vec![0; edges + 16];
        node[count] = 1;
        node[keys] = 0x80;
        node[edges] = 2;
        let mut nodes = BTreeMap::from([(1, node.clone()), (2, node)]);
        for (address, height) in [(1, 0), (1, 1), (1, usize::MAX), (0, 1), (3, 1)] {
            let before = nodes.clone();
            assert_eq!(
                replace_tree_hit(&mut nodes, address, height, voter, [5; 72]),
                None
            );
            assert_eq!(nodes, before);
        }
        for size in [edges + 7, count + 1, 0] {
            nodes.get_mut(&1).unwrap().truncate(size);
            let before = nodes.clone();
            assert_eq!(replace_tree_hit(&mut nodes, 1, 1, voter, [5; 72]), None);
            assert_eq!(nodes, before);
        }
        let leaf = nodes.get_mut(&2).unwrap();
        leaf[count] = 12;
        leaf[keys..keys + if keys == 0 { 32 } else { 20 }].fill(1);
        let before = nodes.clone();
        assert_eq!(replace_tree_hit(&mut nodes, 2, 0, voter, [5; 72]), None);
        assert_eq!(nodes, before);
    }
}
