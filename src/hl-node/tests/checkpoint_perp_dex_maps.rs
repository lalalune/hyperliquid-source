//! Native slot 1 streams from the independent #115 interpreter.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{CaptureSlot, ReductionNode, blake3_hash};
use std::collections::BTreeMap;

const FIXTURE: &str =
    include_str!("../../../research/work-items/RE-009-i11359-perp-dex-map-trees/native.tsv");
type Leaf = (Vec<u64>, [u8; 32]);

fn decode(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn flatten(node: &ReductionNode, path: &mut Vec<u64>, leaves: &mut Vec<Leaf>) {
    match node {
        ReductionNode::Leaf(hash) => leaves.push((path.clone(), *hash)),
        ReductionNode::Nested(rows) => {
            assert!(!rows.is_empty());
            for row in rows {
                path.push(row.index);
                flatten(&row.value, path, leaves);
                path.pop();
            }
        }
    }
}

#[test]
fn dex_tree_maps_match_slot_one_and_reject_inconsistent_nodes() {
    let mut image = vec![0u8; 0x42c8];
    image[0x28] = 41;
    let mut allocations = BTreeMap::new();
    let mut expected = Vec::<Leaf>::new();
    let mut corrupt = Vec::<(u64, usize)>::new();
    for line in FIXTURE.lines() {
        let mut parts = line.split('\t');
        let kind = parts.next().unwrap();
        let key = parts.next().unwrap();
        let data = parts.next().unwrap();
        assert!(parts.next().is_none());
        match kind {
            "field" => image[0x3ac0..0x3ad8].copy_from_slice(&decode(data)),
            "node" => {
                assert!(
                    allocations
                        .insert(key.parse::<u64>().unwrap(), decode(data))
                        .is_none()
                );
            }
            "leaf" => expected.push((
                key.split('.').map(|n| n.parse().unwrap()).collect(),
                blake3_hash(&decode(data)),
            )),
            "reject" => corrupt.push((key.parse().unwrap(), data.parse().unwrap())),
            _ => panic!("unknown fixture row {kind}"),
        }
    }
    let capture = |nodes: &BTreeMap<u64, Vec<u8>>| {
        let inputs = nodes.iter().map(|(&id, b)| (id, &b[..])).collect();
        let report =
            Node115RootReport::from_compact_exchange_with_allocations(&image, 41, &inputs).unwrap();
        match report.slots().nth(1).unwrap().capture {
            Some(CaptureSlot::Value(node)) => Some(node.clone()),
            _ => {
                assert!(report.compute_state_root().is_err());
                None
            }
        }
    };
    let slot = capture(&allocations).expect("tree-backed DEX maps");
    let mut leaves = Vec::new();
    flatten(&slot, &mut Vec::new(), &mut leaves);
    assert_eq!(leaves.len(), 64);
    assert_eq!(leaves, expected);

    assert_eq!(corrupt.len(), 15);
    // The series keys are 3, 7 and 19. The first child must remain
    // distinct from its parent's separator. Different inner maps may
    // repeat a key, as in the positive fixture.
    let first = corrupt[0].0;
    assert_eq!(allocations[&first][8..16], 3u64.to_le_bytes());
    let mut duplicate = allocations.clone();
    duplicate.get_mut(&first).unwrap()[8..16].copy_from_slice(&7u64.to_le_bytes());
    assert!(capture(&duplicate).is_none());

    for (node, offset) in corrupt {
        let mut bad = allocations.clone();
        bad.get_mut(&node).unwrap()[offset] ^= 0x80;
        assert!(capture(&bad).is_none(), "node {node:#x} offset {offset:#x}");
    }
    assert_eq!(allocations.len(), 26);
    for &id in allocations.keys() {
        let mut bad = allocations.clone();
        bad.get_mut(&id).unwrap().pop();
        assert!(capture(&bad).is_none(), "short allocation {id:#x}");
        bad.remove(&id);
        assert!(capture(&bad).is_none(), "missing allocation {id:#x}");
    }
}
