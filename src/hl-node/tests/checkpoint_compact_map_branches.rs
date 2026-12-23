//! Five compact Exchange captures on the same materialized image.
//! The leaf streams and variant layouts come from offline #115 interpretation.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{
    CaptureSlot, ReductionNode, blake3_hash, compute_reduction_node_root,
};
use serde_json::Value;
use std::collections::BTreeMap;

const DATA: &str = include_str!(
    "../../../research/work-items/RE-009-node115-abci-compact-map-branches/oracle.json"
);

const LARGE: &str = include_str!(
    "../../../research/work-items/RE-009-node115-abci-compact-map-branches/large.json"
);

fn bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&s[p..p + 2], 16).unwrap())
        .collect()
}

fn index(v: &Value) -> usize {
    usize::try_from(v.as_u64().unwrap()).unwrap()
}

struct Inputs {
    image: Vec<u8>,
    allocations: BTreeMap<u64, Vec<u8>>,
}

impl Inputs {
    fn load(oracle: &Value, variant: Option<(usize, usize)>) -> Self {
        // The unchanged 54 fields use the same sealed image as
        // RE-009-node115-complete-compact-roots.
        let mut image = vec![0; 0x42c8];
        image[0x28] = 41;
        for at in [0x1b40 + 0x300, 0x1ec8, 0x2278] {
            image[0x1108 + at] = 2;
        }
        let mut allocations = BTreeMap::new();
        let data = |id: &Value| bytes(&oracle["buffers"][index(id)]);
        for slot in oracle["slots"].as_array().unwrap() {
            let cases = slot["cases"].as_array().unwrap();
            let case = match variant {
                Some((id, mask)) if index(&slot["index"]) == id => &cases[mask],
                _ => cases.last().unwrap(),
            };
            let at = index(&slot["offset"]);
            let field = data(&case[0]);
            image[at..at + field.len()].copy_from_slice(&field);
            for node in case[1].as_array().unwrap() {
                let ptr = node[0].as_u64().unwrap();
                assert!(allocations.insert(ptr, data(&node[1])).is_none());
            }
        }
        Self { image, allocations }
    }

    fn inspect(&self) -> Node115RootReport {
        let parts = self
            .allocations
            .iter()
            .map(|(&id, b)| (id, &b[..]))
            .collect();
        Node115RootReport::from_compact_exchange_with_allocations(&self.image, 41, &parts).unwrap()
    }

    fn unavailable(&self, slot: usize) {
        let report = self.inspect();
        assert_eq!(
            report.missing_slots().map(|s| s.index).collect::<Vec<_>>(),
            [slot],
        );
        assert!(report.compute_state_root().is_err());
    }
}

fn compare_leaves(
    node: &ReductionNode,
    path: &mut Vec<u64>,
    expected: &mut std::slice::Iter<'_, Value>,
) {
    match node {
        ReductionNode::Leaf(hash) => {
            let row = expected.next().expect("unexpected leaf");
            let indices = row[0]
                .as_str()
                .unwrap()
                .split('.')
                .map(|i| i.parse::<u64>().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(*path, indices);
            assert_eq!(*hash, blake3_hash(&bytes(&row[1])), "path {path:?}");
        }
        ReductionNode::Nested(rows) => {
            assert!(!rows.is_empty());
            for row in rows {
                path.push(row.index);
                compare_leaves(&row.value, path, expected);
                path.pop();
            }
        }
    }
}

fn verify_variants(data: &str, expected: [(usize, usize, usize); 5]) {
    let oracle: Value = serde_json::from_str(data).unwrap();
    let slots = oracle["slots"].as_array().unwrap();
    assert_eq!(slots.len(), 5);
    let all_trees = Inputs::load(&oracle, None).inspect();
    let missing: Vec<_> = all_trees.missing_slots().map(|s| s.index).collect();
    assert!(missing.is_empty(), "all-tree layout missing {missing:?}");
    for (slot, (id, count, cases)) in slots.iter().zip(expected) {
        assert_eq!(index(&slot["index"]), id);
        assert_eq!(slot["cases"].as_array().unwrap().len(), cases);
        let Some(CaptureSlot::Value(tree)) = all_trees.slots().nth(id).unwrap().capture else {
            panic!("missing tree {id}");
        };
        let mut leaves = slot["leaves"].as_array().unwrap().iter();
        assert_eq!(leaves.len(), count);
        compare_leaves(tree, &mut Vec::new(), &mut leaves);
        assert_eq!(leaves.len(), 0);
        assert_eq!(
            compute_reduction_node_root(tree).unwrap().as_slice(),
            bytes(&slot["root"])
        );
        for mask in 0..cases {
            let report = Inputs::load(&oracle, Some((id, mask))).inspect();
            assert_eq!(report, all_trees, "slot {id} mask {mask:#b}");
            assert_eq!(
                report.compute_state_root().unwrap().as_slice(),
                bytes(&oracle["root"])
            );
        }
    }
}

#[test]
fn mixed_map_representations_preserve_every_leaf_and_complete_root() {
    verify_variants(
        DATA,
        [
            (9, 22, 32),
            (18, 45, 16),
            (22, 12, 2),
            (36, 12, 2),
            (58, 28, 4),
        ],
    );
}

#[test]
fn sixty_five_rows_per_map_with_populated_member_sets() {
    verify_variants(
        LARGE,
        [
            (9, 23, 2),
            (18, 45, 2),
            (22, 12, 2),
            (36, 12, 2),
            (58, 29, 2),
        ],
    );
}

fn invalid_storage(data: &str, buffers: usize) {
    let oracle: Value = serde_json::from_str(data).unwrap();
    let mut input = Inputs::load(&oracle, None);
    let mut corruptions = 0;
    for slot in oracle["slots"].as_array().unwrap() {
        let id = index(&slot["index"]);
        for edit in slot["reject"].as_array().unwrap() {
            let ptr = edit[0].as_u64().unwrap();
            let off = index(&edit[1]);
            let data = bytes(&edit[2]);
            let old = input.allocations[&ptr].clone();
            assert_ne!(old[off..off + data.len()], data);
            input.allocations.get_mut(&ptr).unwrap()[off..off + data.len()].copy_from_slice(&data);
            input.unavailable(id);
            input.allocations.insert(ptr, old);
            corruptions += 1;
        }
        let case = slot["cases"].as_array().unwrap().last().unwrap();
        for row in case[1].as_array().unwrap() {
            let ptr = row[0].as_u64().unwrap();
            let old = input.allocations.remove(&ptr).unwrap();
            input.unavailable(id);
            input.allocations.insert(ptr, old[..old.len() - 1].to_vec());
            input.unavailable(id);
            input.allocations.insert(ptr, old);
            corruptions += 2;
        }
    }
    assert_eq!(input.allocations.len(), buffers);
    assert_eq!(corruptions, 69 + 2 * buffers);

    // A root ID, excessive height, or count are never trusted as an
    // in-process pointer, a recursion budget, or an allocation size.
    for (slot, base) in [
        (9, 0x3f08),
        (18, 0x3ce8 + 24),
        (22, 0x3fc8),
        (36, 0x4038),
        (58, 0x3908 + 96),
    ] {
        for at in [base + 8, base + 16, base + 24] {
            let saved = input.image[at..at + 8].to_vec();
            input.image[at..at + 8].fill(0xff);
            input.unavailable(slot);
            input.image[at..at + 8].copy_from_slice(&saved);
        }
    }
}

#[test]
fn absent_or_inconsistent_storage_preserves_only_the_unaffected_slots() {
    invalid_storage(DATA, 86);
    invalid_storage(LARGE, 183);
}
