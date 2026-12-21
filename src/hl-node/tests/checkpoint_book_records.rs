//! Order book records against trees that node #115's own slot 2 visitor
//! (0x5967d80) built from the same bytes, in `tools/x86_115.py`.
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

fn capture(field: &[u8], allocations: &BTreeMap<u64, Vec<u8>>) -> Option<ReductionNode> {
    let mut image = vec![0; 0x42c8];
    image[0x28] = 41;
    image[0x3ad8..0x3af0].copy_from_slice(field);
    let borrowed = allocations.iter().map(|(k, v)| (*k, &v[..])).collect();
    let report =
        Node115RootReport::from_compact_exchange_with_allocations(&image, 41, &borrowed).unwrap();
    match report.slots().nth(2).unwrap().capture {
        Some(CaptureSlot::Value(value)) => Some(value.clone()),
        _ => None,
    }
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
