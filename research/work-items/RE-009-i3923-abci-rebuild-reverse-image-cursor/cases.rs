#[path = "../../../src/node115-raw-history-retention/reverse_cursor.rs"]
mod recovery;
use recovery::*;
fn put(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn q(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn half(b: &mut [u8], at: usize, v: usize) {
    b[at..at + 2].copy_from_slice(&(v as u16).to_le_bytes());
}
fn fresh(root: u64, height: u64, n: usize) -> Cursor {
    let mut c = [0xa5; 72];
    put(&mut c, 32, 1);
    put(&mut c, 40, 0);
    put(&mut c, 48, root);
    put(&mut c, 56, height);
    put(&mut c, 64, n as u64);
    c
}
// Recursive ascending traversal builds an independent location oracle. The
// tested implementation instead descends right edges and follows backlinks.
fn build(
    nodes: &mut Nodes,
    width: usize,
    height: u64,
    parent: u64,
    slot: usize,
    rows: &mut Vec<Entry>,
) -> u64 {
    let id = nodes.len() as u64 + 1;
    nodes.insert(id, vec![]);
    let mut b = vec![0x5a; if height == 0 { 456 } else { 552 }];
    put(&mut b, 352, parent);
    half(&mut b, 448, slot);
    half(&mut b, 450, width);
    for i in 0..=width {
        if height > 0 {
            let child = build(nodes, width, height - 1, id, i, rows);
            put(&mut b, 456 + 8 * i, child);
        }
        if i < width {
            let ordinal = rows.len() as u64;
            let key = if ordinal % 2 == 0 {
                ordinal / 2
            } else {
                (1 << 63) + ordinal / 2
            };
            // Payload is deliberately unrelated to key; each byte lane varies.
            put(&mut b, 360 + 8 * i, key);
            for lane in 0..32 {
                b[32 * i + lane] = (ordinal as u8).wrapping_mul(31).wrapping_add(lane as u8);
            }
            rows.push(Entry { node: id, slot: i });
        }
    }
    nodes.insert(id, b);
    id
}
#[test]
fn whole_traversal_and_native_staging() {
    let mut total = 0;
    for (width, height) in [
        (0, 0),
        (1, 0),
        (5, 0),
        (11, 0),
        (1, 1),
        (5, 1),
        (11, 1),
        (1, 3),
        (5, 3),
        (1, 8),
        (1, 9),
    ] {
        let mut nodes = Nodes::new();
        let mut rows = vec![];
        let root = build(&mut nodes, width, height, 0, 0, &mut rows);
        // Put monotonically ordered unsigned keys into independently enumerated slots.
        for (i, e) in rows.iter().enumerate() {
            put(
                nodes.get_mut(&e.node).unwrap(),
                e.key_offset(),
                u64::MAX - (rows.len() - 1 - i) as u64,
            );
        }
        let saved = nodes.clone();
        let mut c = fresh(root, height, rows.len());
        for (i, expected) in rows.iter().rev().enumerate() {
            let got = next_back(&nodes, &mut c).unwrap().unwrap();
            assert_eq!(&got, expected);
            assert_eq!(&c[..32], &[0xa5; 32]);
            assert_eq!(q(&c, 48), 0);
            assert_eq!(q(&c, 64), (rows.len() - 1 - i) as u64);
            assert_eq!(q(&nodes[&got.node], got.key_offset()), u64::MAX - i as u64);
            let ordinal = rows.len() - 1 - i;
            for lane in 0..32 {
                assert_eq!(
                    nodes[&got.node][got.value_offset() + lane],
                    (ordinal as u8).wrapping_mul(31).wrapping_add(lane as u8)
                );
            }
            let staged = &nodes[&q(&c, 40)];
            assert_eq!(staged.len(), 456);
            // After an internal key, staging selects the rightmost leaf of its left
            // subtree; locate that leaf via the independent next ascending location.
            if saved[&got.node].len() == 552 {
                let previous = rows[ordinal - 1];
                assert_eq!(q(&c, 40), previous.node);
                assert_eq!(q(&c, 56), previous.slot as u64 + 1);
            } else {
                assert_eq!(q(&c, 40), got.node);
                assert_eq!(q(&c, 56), got.slot as u64);
            }
            total += 1;
        }
        let done = c;
        for _ in 0..3 {
            assert_eq!(next_back(&nodes, &mut c), Ok(None));
            assert_eq!(c, done);
        }
        assert_eq!(nodes, saved);
    }
    assert_eq!(total, 3042);
}
#[test]
fn resumed_internal_edge_and_tag_upper_word() {
    let mut nodes = Nodes::new();
    let mut rows = vec![];
    let root = build(&mut nodes, 5, 2, 0, 0, &mut rows);
    for e in rows.iter().filter(|e| nodes[&e.node].len() == 552) {
        let level = if e.node == root { 2 } else { 1 };
        let mut c = fresh(root, 2, 1);
        put(&mut c, 32, 0xfeed_beef_0000_0001);
        put(&mut c, 40, e.node);
        put(&mut c, 48, level);
        put(&mut c, 56, e.slot as u64 + 1);
        assert_eq!(next_back(&nodes, &mut c), Ok(Some(*e)));
        assert_eq!(q(&c, 32), 0xfeed_beef_0000_0001);
        assert_eq!(q(&c, 48), 0);
    }
    let mut c = fresh(root, 2, 1);
    put(&mut c, 32, 0xfeed_beef_0000_0001);
    next_back(&nodes, &mut c).unwrap();
    assert_eq!(q(&c, 32), 1);
}
#[test]
fn malformed_images_are_atomic_and_empty_short_circuits() {
    let mut nodes = Nodes::new();
    let mut rows = vec![];
    let root = build(&mut nodes, 1, 2, 0, 0, &mut rows);
    let base = fresh(root, 2, rows.len());
    let reject = |n: &Nodes, c: Cursor| {
        let mut copy = c;
        assert!(next_back(n, &mut copy).is_err());
        assert_eq!(copy, c);
    };
    for tag in [0, 2, u64::MAX] {
        let mut c = base;
        put(&mut c, 32, tag);
        reject(&nodes, c);
    }
    let mut bad = nodes.clone();
    bad.get_mut(&root).unwrap().truncate(551);
    reject(&bad, base);
    let mut bad = nodes.clone();
    half(bad.get_mut(&root).unwrap(), 450, 12);
    reject(&bad, base);
    let mut bad = nodes.clone();
    put(bad.get_mut(&root).unwrap(), 464, 999);
    reject(&bad, base);
    let last = rows.last().unwrap().node;
    let mut bad = nodes.clone();
    put(bad.get_mut(&last).unwrap(), 352, 0);
    reject(&bad, base);
    let mut bad = nodes.clone();
    half(bad.get_mut(&last).unwrap(), 448, 9);
    reject(&bad, base);
    let mut c = base;
    put(&mut c, 56, u64::MAX);
    reject(&nodes, c);
    let mut c = base;
    put(&mut c, 40, last);
    put(&mut c, 48, 0);
    put(&mut c, 56, 12);
    reject(&nodes, c);
    let mut c = base;
    put(&mut c, 40, rows[0].node);
    put(&mut c, 48, 0);
    put(&mut c, 56, 0);
    reject(&nodes, c);
    let mut c = [0xff; 72];
    put(&mut c, 64, 0);
    let saved = c;
    assert_eq!(next_back(&Nodes::new(), &mut c), Ok(None));
    assert_eq!(c, saved);
    // A too-large remaining count reaches the native missing-parent failure.
    let mut c = base;
    put(&mut c, 64, rows.len() as u64 + 1);
    for _ in &rows {
        next_back(&nodes, &mut c).unwrap();
    }
    reject(&nodes, c);
}

#[test]
fn unsigned_keys_and_fiftieth_prefix() {
    let mut nodes = Nodes::new();
    let mut rows = vec![];
    let root = build(&mut nodes, 6, 0, 0, 0, &mut rows);
    let keys = [0, 1, (1u64 << 63) - 1, 1u64 << 63, u64::MAX - 1, u64::MAX];
    for (e, key) in rows.iter().zip(keys) {
        put(nodes.get_mut(&e.node).unwrap(), e.key_offset(), key);
    }
    let mut c = fresh(root, 0, 6);
    for key in keys.into_iter().rev() {
        let e = next_back(&nodes, &mut c).unwrap().unwrap();
        assert_eq!(q(&nodes[&e.node], e.key_offset()), key);
    }
    let mut nodes = Nodes::new();
    let mut rows = vec![];
    let root = build(&mut nodes, 11, 1, 0, 0, &mut rows);
    let mut c = fresh(root, 1, rows.len());
    for e in rows.iter().rev().take(50) {
        assert_eq!(next_back(&nodes, &mut c), Ok(Some(*e)));
    }
    assert_eq!(q(&c, 64), 93);
    assert_eq!(next_back(&nodes, &mut c), Ok(Some(rows[92])));
}
