//! Order books against trees that node #115's own slot 2 visitor (0x5967d80)
//! built from the same bytes, in `tools/x86_115.py`. Its slot 1 visitor
//! (0x4307630) builds the same tree for the books of one DEX.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{CaptureSlot, ReductionNode, blake3_hash};
use std::collections::BTreeMap;

const NATIVE: &str =
    include_str!("../../../research/work-items/RE-009-i11359-compact-book-records/native.tsv");

#[derive(Default)]
struct Case {
    field: Vec<u8>,
    allocations: BTreeMap<u64, Vec<u8>>,
    leaves: Vec<(Vec<u64>, [u8; 32])>,
    /// Allocation ID, offset and invalid byte.
    invalid: Vec<(u64, usize, u8)>,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> BTreeMap<&'static str, Case> {
    let mut cases = BTreeMap::<_, Case>::new();
    for line in NATIVE.lines() {
        let c = line.split('\t').collect::<Vec<_>>();
        let case = cases.entry(c[0]).or_default();
        match c[1] {
            "field" => case.field = unhex(c[3]),
            "allocation" => {
                case.allocations.insert(c[2].parse().unwrap(), unhex(c[3]));
            }
            "leaf" => case.leaves.push((
                c[2].split('.').map(|i| i.parse().unwrap()).collect(),
                blake3_hash(&unhex(c[3].trim_matches('-'))),
            )),
            "invalid" => {
                let (offset, byte) = c[3].split_once(' ').unwrap();
                case.invalid.push((
                    c[2].parse().unwrap(),
                    offset.parse().unwrap(),
                    byte.parse().unwrap(),
                ));
            }
            other => panic!("row {other}"),
        }
    }
    cases
}

fn slot(
    index: usize,
    at: usize,
    field: &[u8],
    allocations: &BTreeMap<u64, Vec<u8>>,
) -> Option<ReductionNode> {
    let mut image = vec![0; 0x42c8];
    image[0x28] = 41;
    image[at..at + 24].copy_from_slice(field);
    let borrowed = allocations.iter().map(|(k, v)| (*k, &v[..])).collect();
    let report =
        Node115RootReport::from_compact_exchange_with_allocations(&image, 41, &borrowed).unwrap();
    match report.slots().nth(index).unwrap().capture {
        Some(CaptureSlot::Value(value)) => Some(value.clone()),
        _ => None,
    }
}

fn capture(field: &[u8], allocations: &BTreeMap<u64, Vec<u8>>) -> Option<ReductionNode> {
    slot(2, 0x3ad8, field, allocations)
}

/// Child 0.0 of slot 1, for one DEX that is empty apart from its books.
fn dex_books(field: &[u8], allocations: &BTreeMap<u64, Vec<u8>>) -> Option<ReductionNode> {
    let mut dex = vec![0; 512];
    dex[..24].copy_from_slice(field);
    let mut allocations = allocations.clone();
    assert!(allocations.insert(1, dex).is_none());
    let list = [1u64, 1, 1].map(u64::to_le_bytes).concat();
    let mut node = slot(1, 0x3ac0, &list, &allocations)?;
    for _ in 0..2 {
        let ReductionNode::Nested(rows) = node else {
            panic!("slot 1 has no books")
        };
        node = rows.into_iter().find(|row| row.index == 0)?.value;
    }
    Some(node)
}

fn flatten(node: &ReductionNode, path: &mut Vec<u64>, out: &mut Vec<(Vec<u64>, [u8; 32])>) {
    match node {
        ReductionNode::Leaf(hash) => out.push((path.clone(), *hash)),
        ReductionNode::Nested(rows) => {
            assert!(!rows.is_empty(), "empty group at {path:?}");
            for row in rows {
                path.push(row.index);
                flatten(&row.value, path, out);
                path.pop();
            }
        }
    }
}

#[test]
fn book_records_match_the_native_visitor() {
    let cases = cases();
    assert_eq!(cases.len(), 4);
    for (name, case) in cases {
        let mut got = Vec::new();
        let root = capture(&case.field, &case.allocations).expect(name);
        flatten(&root, &mut Vec::new(), &mut got);
        assert_eq!(got.len(), case.leaves.len(), "{name}");
        for (got, want) in got.iter().zip(&case.leaves) {
            assert_eq!(got, want, "{name}");
        }
        assert!(
            dex_books(&case.field, &case.allocations) == Some(root),
            "{name}: slot 1"
        );
    }
}

#[test]
fn incomplete_or_invalid_records_leave_the_slot_missing() {
    let mut invalid = 0;
    for (name, case) in cases() {
        for id in case.allocations.keys() {
            let mut bad = case.allocations.clone();
            bad.get_mut(id).unwrap().pop();
            assert!(
                capture(&case.field, &bad).is_none(),
                "{name}: short {id:#x}"
            );
            bad.remove(id);
            assert!(capture(&case.field, &bad).is_none(), "{name}: no {id:#x}");
        }
        for &(id, offset, byte) in &case.invalid {
            let mut bad = case.allocations.clone();
            bad.get_mut(&id).unwrap()[offset] = byte;
            assert!(
                capture(&case.field, &bad).is_none(),
                "{name}: {id:#x}+{offset:#x}"
            );
            invalid += 1;
        }
    }
    assert_eq!(invalid, 25);
}
