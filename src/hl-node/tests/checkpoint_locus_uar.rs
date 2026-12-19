//! Locus child 7 (`uaR`) read from a compact Exchange image with borrowed
//! allocation images. Expected trees follow the raw layout of
//! RE-009-node115-rmp-locus-uar-root (address stream, enum branch with one
//! payload stream per tag 0-3 and a shared tag stream at 4, per-user
//! counts, total count). The field offset comes from the pinned capture
//! table, not from the implementation.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};
use std::collections::BTreeMap;

const CAPTURES: &str = include_str!(
    "../../../research/work-items/RE-009-node115-locus-context-root-captures/captures.tsv"
);
const HEIGHT: u64 = 41;
const TREE: u64 = 1 << 63;

fn uar_offset() -> usize {
    let row = CAPTURES
        .lines()
        .find(|line| line.starts_with("0.7\t"))
        .unwrap();
    let cols: Vec<_> = row.split('\t').collect();
    assert_eq!(cols[1], "uaR");
    assert_eq!(cols[4], "0x3c52840");
    usize::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap()
}

fn compact_image() -> Vec<u8> {
    let mut bytes = vec![0; 0x42c8];
    bytes[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    bytes
}

fn put_words(image: &mut [u8], at: usize, words: &[u64]) {
    for (i, w) in words.iter().enumerate() {
        image[at + 8 * i..at + 8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
}

fn uar(image: &[u8], allocations: &BTreeMap<u64, Vec<u8>>) -> Option<ReductionNode> {
    let borrowed: BTreeMap<u64, &[u8]> = allocations
        .iter()
        .map(|(k, v)| (*k, v.as_slice()))
        .collect();
    let report =
        Node115RootReport::from_compact_exchange_with_allocations(image, HEIGHT, &borrowed)
            .unwrap();
    report.locus_children().nth(7).unwrap().capture.cloned()
}

fn leaf(bytes: &[u8]) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(bytes))
}

fn words(values: &[u64]) -> ReductionNode {
    leaf(
        &values
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect::<Vec<_>>(),
    )
}

fn branch(rows: impl IntoIterator<Item = (u64, ReductionNode)>) -> ReductionNode {
    ReductionNode::Nested(
        rows.into_iter()
            .map(|(index, value)| ReductionRow { index, value })
            .collect(),
    )
}

/// A record of the enum set: tag qword, payload qword.
type Record = (u64, u64);

/// Set node: records at 16*i, parent +0xb0, edge +0xb8, length +0xba,
/// edges from +0xc0. Padding bytes are 0x5c to show they are not read.
fn set_node(parent: u64, edge: u16, records: &[Record], children: &[u64]) -> Vec<u8> {
    let mut b = vec![0x5c; 0xc0 + 8 * children.len()];
    for (i, (tag, payload)) in records.iter().enumerate() {
        b[16 * i..16 * i + 8].copy_from_slice(&tag.to_le_bytes());
        b[16 * i + 8..16 * i + 16].copy_from_slice(&payload.to_le_bytes());
    }
    b[0xb0..0xb8].copy_from_slice(&parent.to_le_bytes());
    b[0xb8..0xba].copy_from_slice(&edge.to_le_bytes());
    b[0xba..0xbc].copy_from_slice(&(records.len() as u16).to_le_bytes());
    for (i, c) in children.iter().enumerate() {
        b[0xc0 + 8 * i..0xc8 + 8 * i].copy_from_slice(&c.to_le_bytes());
    }
    b
}

/// A 24-byte set descriptor (root, height, length).
fn set_value(root: u64, height: u64, len: u64) -> [u8; 24] {
    let mut v = [0; 24];
    v[..8].copy_from_slice(&root.to_le_bytes());
    v[8..16].copy_from_slice(&height.to_le_bytes());
    v[16..].copy_from_slice(&len.to_le_bytes());
    v
}

/// A 48-byte map row: Address key, padding, set descriptor at +0x18.
fn map_row(key: u8, value: [u8; 24]) -> Vec<u8> {
    let mut row = vec![0xee; 0x30];
    row[..20].fill(key);
    row[0x18..].copy_from_slice(&value);
    row
}

fn ring(image: &mut [u8], id: u64, capacity: u64, head: u64, len: u64) {
    put_words(image, uar_offset(), &[capacity, id, head, len]);
}

/// The raw subtree of a nonempty map from its independent column streams.
fn expected(keys: &[u8], records: &[Record], per_user: &[u64]) -> ReductionNode {
    let address = leaf(&keys.iter().flat_map(|k| [*k; 20]).collect::<Vec<_>>());
    let mut values = Vec::new();
    if !records.is_empty() {
        let mut enums = Vec::new();
        for tag in 0..4 {
            let payloads: Vec<u64> = records.iter().filter(|r| r.0 == tag).map(|r| r.1).collect();
            if !payloads.is_empty() {
                enums.push((tag, words(&payloads)));
            }
        }
        let tags: Vec<u64> = records.iter().map(|r| r.0).collect();
        enums.push((4, words(&tags)));
        values.push((0, branch(enums)));
    }
    values.push((1, words(per_user)));
    branch([
        (0, address),
        (1, branch(values)),
        (2, words(&[keys.len() as u64])),
    ])
}

#[test]
fn empty_map_hashes_only_the_user_count() {
    let image = compact_image();
    assert_eq!(uar_offset(), 0x9f8);
    assert_eq!(
        uar(&image, &BTreeMap::new()),
        Some(branch([(2, words(&[0]))]))
    );
}

/// Users 0x11 (three records, one per class) and 0x22 (empty set) in a
/// wrapped ring: capacity 3, head 2, so the second user is at index 0.
fn two_user_ring() -> (Vec<u8>, BTreeMap<u64, Vec<u8>>) {
    let mut image = compact_image();
    let mut buffer = vec![0xab; 3 * 0x30];
    buffer[2 * 0x30..].copy_from_slice(&map_row(0x11, set_value(10, 0, 3)));
    buffer[..0x30].copy_from_slice(&map_row(0x22, set_value(0, 0, 0)));
    ring(&mut image, 1, 3, 2, 2);
    let set = set_node(0, 0x7777, &[(0, 0x0102), (2, 0x0304), (5, 0xdead)], &[]);
    (image, BTreeMap::from([(1, buffer), (10, set)]))
}

#[test]
fn ring_rows_stream_addresses_records_and_counts_in_visit_order() {
    let (image, allocations) = two_user_ring();
    let records = [(0, 0x0102), (2, 0x0304), (5, 0)];
    assert_eq!(
        uar(&image, &allocations),
        Some(expected(&[0x11, 0x22], &records, &[3, 0]))
    );
    // The unit variant's payload word is not read.
    let mut changed = allocations.clone();
    changed.get_mut(&10).unwrap()[2 * 16 + 8] ^= 0xff;
    assert_eq!(uar(&image, &changed), uar(&image, &allocations));
    // A payload change alters only its own tag stream.
    let mut changed = allocations.clone();
    changed.get_mut(&10).unwrap()[16 + 8] ^= 0xff;
    let after = expected(&[0x11, 0x22], &[(0, 0x0102), (2, 0x03fb), (5, 0)], &[3, 0]);
    assert_eq!(uar(&image, &changed), Some(after));
}

#[test]
fn users_without_records_leave_the_enum_branch_absent() {
    let mut image = compact_image();
    let mut buffer = map_row(0x31, set_value(0, 0, 0));
    buffer.extend(map_row(0x32, set_value(99, 3, 0)));
    ring(&mut image, 4, 2, 0, 2);
    let allocations = BTreeMap::from([(4, buffer)]);
    // An empty set does not read its root (here a dangling 99).
    assert_eq!(
        uar(&image, &allocations),
        Some(expected(&[0x31, 0x32], &[], &[0, 0]))
    );
}

#[test]
fn set_records_follow_in_order_traversal_across_users() {
    let mut image = compact_image();
    let mut buffer = map_row(0x41, set_value(20, 1, 5));
    buffer.extend(map_row(0x42, set_value(30, 0, 2)));
    ring(&mut image, 2, 2, 0, 2);
    // Height 1: left leaf, separator, right leaf.
    let root = set_node(0, 0, &[(1, 7)], &[21, 22]);
    let left = set_node(20, 0, &[(0, 1), (0, 2)], &[]);
    let right = set_node(20, 1, &[(3, 9), (6, 0)], &[]);
    let second = set_node(0, 0, &[(1, 8), (4, 0)], &[]);
    let allocations = BTreeMap::from([
        (2, buffer),
        (20, root),
        (21, left),
        (22, right),
        (30, second),
    ]);
    let records = [(0, 1), (0, 2), (1, 7), (3, 9), (6, 0), (1, 8), (4, 0)];
    assert_eq!(
        uar(&image, &allocations),
        Some(expected(&[0x41, 0x42], &records, &[5, 2]))
    );
}

#[test]
fn tree_backed_map_uses_separate_key_and_value_arrays() {
    let mut image = compact_image();
    put_words(&mut image, uar_offset(), &[TREE, 50, 0, 2]);
    // Map leaf: values at 8 + 24*i, keys at 0x110 + 20*i, length +0x1ee.
    let mut node = vec![0x99; 0x1f0];
    node[..8].fill(0);
    for (i, (key, value)) in [(0x51u8, set_value(60, 0, 1)), (0x52, set_value(0, 0, 0))]
        .into_iter()
        .enumerate()
    {
        node[8 + 24 * i..32 + 24 * i].copy_from_slice(&value);
        node[0x110 + 20 * i..0x124 + 20 * i].fill(key);
    }
    node[0x1ee..0x1f0].copy_from_slice(&2u16.to_le_bytes());
    let set = set_node(0, 0, &[(3, 0xabcdef)], &[]);
    let allocations = BTreeMap::from([(50, node), (60, set)]);
    assert_eq!(
        uar(&image, &allocations),
        Some(expected(&[0x51, 0x52], &[(3, 0xabcdef)], &[1, 0]))
    );
}

#[test]
fn inconsistent_sets_leave_only_uar_unknown() {
    let (image, allocations) = two_user_ring();
    let baseline = {
        let borrowed: BTreeMap<u64, &[u8]> = allocations
            .iter()
            .map(|(k, v)| (*k, v.as_slice()))
            .collect();
        Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &borrowed)
            .unwrap()
            .missing_locus_children()
            .map(|c| c.field)
            .collect::<Vec<_>>()
    };
    assert!(!baseline.contains(&"uaR"));
    let mutate = |f: &dyn Fn(&mut BTreeMap<u64, Vec<u8>>)| {
        let mut changed = allocations.clone();
        f(&mut changed);
        changed
    };
    let cases: [(&str, BTreeMap<u64, Vec<u8>>); 6] = [
        (
            "tag past the seven arms",
            mutate(&|a| a.get_mut(&10).unwrap()[0] = 7),
        ),
        (
            "duplicate record",
            mutate(&|a| {
                let node = a.get_mut(&10).unwrap();
                node[16..32].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0]);
            }),
        ),
        (
            "missing set node",
            mutate(&|a| {
                a.remove(&10);
            }),
        ),
        (
            "node length past the stored count",
            mutate(&|a| {
                a.get_mut(&1).unwrap()[2 * 0x30 + 0x28] = 2;
            }),
        ),
        (
            "stored count past the node",
            mutate(&|a| {
                a.get_mut(&1).unwrap()[2 * 0x30 + 0x28] = 4;
            }),
        ),
        (
            "nonempty set without a root",
            mutate(&|a| {
                a.get_mut(&1).unwrap()[2 * 0x30 + 0x18] = 0;
            }),
        ),
    ];
    for (name, changed) in cases {
        assert_eq!(uar(&image, &changed), None, "{name}");
        let borrowed: BTreeMap<u64, &[u8]> =
            changed.iter().map(|(k, v)| (*k, v.as_slice())).collect();
        let report =
            Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &borrowed)
                .unwrap();
        // Exactly uaR joins the missing children, in native order.
        let want: Vec<_> = report
            .locus_children()
            .map(|c| c.field)
            .filter(|f| *f == "uaR" || baseline.contains(f))
            .collect();
        let missing: Vec<_> = report.missing_locus_children().map(|c| c.field).collect();
        assert_eq!(missing, want, "{name}");
        assert!(report.to_string().contains("[0.7] uaR"), "{name}");
    }
    // A duplicate Address key is rejected by the shared map reader.
    let mut changed = allocations.clone();
    changed.get_mut(&1).unwrap()[..20].fill(0x11);
    assert_eq!(uar(&image, &changed), None);
}
