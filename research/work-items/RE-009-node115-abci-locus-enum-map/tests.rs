use super::*;

fn slots(out: &Node) -> &[Option<Node>] {
    let Node::Children(slots) = out else {
        panic!("expected branch")
    };
    slots
}

fn words(out: &Node, slot: usize, expected: &[u64]) {
    let Some(Node::Leaf(writer)) = &slots(out)[slot] else {
        panic!("expected word leaf")
    };
    let bytes: Vec<_> = expected.iter().flat_map(|x| x.to_le_bytes()).collect();
    assert_eq!(writer.buffer(), bytes);
}

fn branch(n: usize) -> Node {
    Node::Children((0..n).map(|_| None).collect())
}

#[test]
fn ordered_variants_reuse_one_tag_column() {
    let mut out = erase_uar(&Item::AllBoleTokens).children();
    assert_eq!(slots(&out).len(), 5);
    assert!(slots(&out).iter().all(Option::is_none));
    for item in [
        Item::ActivateDexAbstraction,
        Item::Pdi(Pdi(0)),
        Item::Perp(Perp(0x0102030405060708)),
        Item::Spot(Spot(u64::MAX)),
        Item::Perp(Perp(7)),
        Item::Token(Token(257)),
        Item::AllBoleTokens,
        Item::ActivateUnifiedAccount,
    ] {
        erase_uar(&item).visit(&mut out).unwrap();
    }
    words(&out, 0, &[0x0102030405060708, 7]);
    words(&out, 1, &[u64::MAX]);
    words(&out, 2, &[257]);
    words(&out, 3, &[0]);
    words(&out, 4, &[4, 3, 0, 1, 0, 2, 6, 5]);
}

#[test]
fn sparse_writes_require_only_touched_slots() {
    let mut out = branch(6);
    Item::ActivateUnifiedAccount.visit(&mut out).unwrap();
    words(&out, 4, &[5]);
    assert!(slots(&out)[..4].iter().all(Option::is_none));
    assert!(slots(&out)[5].is_none());

    let mut short = branch(4);
    let payload = Item::Pdi(Pdi(23));
    assert_eq!(payload.visit(&mut short), Err(Error::NoSlot));
    words(&short, 3, &[23]); // The first write survives failure at index 4.
    assert_eq!(Item::AllBoleTokens.visit(&mut short), Err(Error::NoSlot));
    assert_eq!(payload.visit(&mut branch(3)), Err(Error::NoSlot));
    assert_eq!(payload.visit(&mut 0u64.children()), Err(Error::NotChildren));
    assert_eq!(
        Item::AllBoleTokens.visit(&mut 0u64.children()),
        Err(Error::NotChildren)
    );
    let mut wrong = Node::Children(vec![Some(branch(0)), None, None, None, None]);
    assert_eq!(Item::Perp(Perp(9)).visit(&mut wrong), Err(Error::NotLeaf));
    assert!(slots(&wrong)[4].is_none());
}

#[test]
fn empty_then_wrapped_ring_and_multilevel_tree() {
    let empty = Pairs::Row(VecDeque::new());
    let mut out = erase_map(&empty).children();
    assert_eq!(slots(&out).len(), 3);
    erase_map(&empty).visit(&mut out).unwrap();
    assert!(slots(&out)[..2].iter().all(Option::is_none));
    words(&out, 2, &[0]);

    let mut ring = VecDeque::with_capacity(4);
    for n in [1, 2, 3, 4] {
        ring.push_back((Perp(n), Perp(n * 100)));
    }
    ring.pop_front();
    ring.push_back((Perp(0), Perp(u64::MAX)));
    assert!(!ring.as_slices().1.is_empty());
    erase_map(&Pairs::Row(ring)).visit(&mut out).unwrap();
    words(&out, 0, &[2, 3, 4, 0]);
    words(&out, 1, &[200, 300, 400, u64::MAX]);
    words(&out, 2, &[0, 4]);

    let tree = Pairs::Tree((0..80).rev().map(|i| (Perp(i), Perp(80 - i))).collect());
    let mut out = tree.children();
    tree.visit(&mut out).unwrap();
    words(&out, 0, &(0..80).collect::<Vec<_>>());
    words(&out, 1, &(1..=80).rev().collect::<Vec<_>>());
    words(&out, 2, &[80]);
}

#[test]
fn map_checks_exact_arity_and_stops_at_first_error() {
    let item = Pairs::Row([(Perp(9), Perp(5))].into());
    for n in [0, 2, 4] {
        let mut out = branch(n);
        assert_eq!(item.visit(&mut out), Err(Error::ChildCount));
        assert!(slots(&out).iter().all(Option::is_none));
    }
    assert_eq!(item.visit(&mut 0u64.children()), Err(Error::NotChildren));
    let mut wrong = Node::Children(vec![None, Some(branch(0)), None]);
    assert_eq!(item.visit(&mut wrong), Err(Error::NotLeaf));
    words(&wrong, 0, &[9]);
    assert!(slots(&wrong)[2].is_none());
}
