use super::*;

pub(super) fn small(keys: &[u64]) -> Map {
    Map::Small(keys.iter().map(|k| (*k, VALUE)).collect())
}

fn node(keys: &[u64]) -> Box<Node> {
    let mut n = Box::new(Node {
        parent: 0,
        values: [VALUE; 11],
        keys: [0; 11],
        parent_index: 0,
        len: keys.len() as u16,
        edges: Default::default(),
    });
    n.keys[..keys.len()].copy_from_slice(keys);
    n
}

pub(super) fn tree() -> Map {
    let mut root = node(&[1 << 63]);
    root.edges[0] = Some(node(&[0, 1, 3, 4, 5]));
    root.edges[1] = Some(node(&[
        u64::MAX - 4,
        u64::MAX - 3,
        u64::MAX - 2,
        u64::MAX - 1,
        u64::MAX,
    ]));
    Map::Tree(Tree {
        root: Some(root),
        height: 1,
        len: 11,
    })
}
