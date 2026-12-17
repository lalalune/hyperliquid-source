#[global_allocator]
static ALLOCATOR: std::alloc::System = std::alloc::System;

pub enum Node {
    Children(Vec<Node>),
    Leaf,
    Empty,
}

#[inline(never)]
fn children<const N: usize>() -> Node {
    let mut children = Vec::with_capacity(N);
    for _ in 0..N {
        children.push(Node::Empty);
    }
    Node::Children(children)
}

fn main() {
    std::hint::black_box([
        children::<1>,
        children::<2>,
        children::<3>,
        children::<4>,
        children::<5>,
        children::<6>,
        children::<7>,
        children::<8>,
        children::<9>,
        children::<10>,
        children::<11>,
        children::<12>,
        children::<13>,
        children::<14>,
        children::<15>,
        children::<16>,
    ]);
}

#[test]
fn empty_slots() {
    assert_eq!(std::mem::size_of::<Node>(), 24);
    assert_eq!(std::mem::align_of::<Node>(), 8);
    fn check<const N: usize>() {
        let Node::Children(group) = children::<N>() else {
            panic!()
        };
        assert_eq!((group.len(), group.capacity()), (N, N));
        assert!(group.iter().all(|n| matches!(n, Node::Empty)));
    }
    check::<0>();
    check::<1>();
    check::<2>();
    check::<3>();
    check::<16>();
}
