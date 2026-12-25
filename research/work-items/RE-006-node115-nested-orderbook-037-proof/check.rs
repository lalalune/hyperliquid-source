use cursor::{search, Node115VariantANode};
use std::ptr::NonNull;

fn leaf(keys: &[u64]) -> Leaf {
    let mut n = Leaf {
        parent: std::ptr::null(),
        keys: [0; 11],
        vals: [0; 11],
        parent_idx: 0,
        len: keys.len() as u16,
    };
    n.keys[..keys.len()].copy_from_slice(keys);
    n.vals.fill(999);
    n
}

fn model(n: &Leaf, id: u64) -> Node115VariantANode {
    let mut m = Node115VariantANode {
        id,
        count: n.len,
        keys: [0; 22],
        children: [0; 23],
    };
    m.keys[..11].copy_from_slice(&n.keys);
    m
}

fn main() {
    assert_eq!(std::mem::offset_of!(Leaf, vals), 0x60);
    assert_eq!(std::mem::offset_of!(Branch, children), 0xc0);
    let left = leaf(&[0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20]);
    let right = leaf(&[24, u64::MAX]);
    let mut root = Branch {
        leaf: leaf(&[22]),
        children: [NonNull::from(&left); 12],
    };
    root.children[1] = NonNull::from(&right);
    let mut nodes = [model(&root.leaf, 0), model(&left, 1), model(&right, 2)];
    nodes[0].children[..2].copy_from_slice(&[1, 2]);
    let pointers = [
        NonNull::from(&root).cast::<Leaf>(),
        NonNull::from(&left),
        NonNull::from(&right),
    ];
    for key in (0..=25).chain([u64::MAX]) {
        let record = search(&nodes, 0, 1, key).unwrap();
        // All prefixes initialized, branch has both children, leaves stay live.
        let (flag, h) = match unsafe { search_tree(pointers[0], 1, &key) } {
            Search::Found(h) => (0, h),
            Search::GoDown(h) => (1, h),
        };
        assert_eq!(
            (flag, h.node, h.height, h.idx),
            (
                record.flag,
                pointers[record.node as usize],
                record.height as usize,
                record.position as usize
            )
        );
    }
    println!("child differential: 27 records agree including internal hit, leaf position 11 and u64::MAX");
}
