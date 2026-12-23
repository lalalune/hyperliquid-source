//! Complete compact images with independent slot, child and root comparisons.
//! The run uses synthetic allocation images only.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{
    CaptureSlot, ReductionNode, compute_reduction_node_root, encode_reduction_node,
};
use serde_json::Value;
use std::collections::BTreeMap;
const REFERENCE: &str =
    include_str!("../../../research/work-items/RE-009-node115-complete-compact-roots/oracle.json");
const DELAYED: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-all-actions/oracle.json");

fn bytes(s: &Value) -> Vec<u8> {
    let hex = s.as_str().unwrap();
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

fn image(sealed: bool) -> Vec<u8> {
    let mut raw = vec![0; 0x42c8];
    raw[0x28..0x30].copy_from_slice(&41u64.to_le_bytes());
    if sealed {
        for offset in [0x1b40 + 0x300, 0x1ec8, 0x2278] {
            let at = 0x1108 + offset;
            raw[at..at + 4].copy_from_slice(&2u32.to_le_bytes());
        }
    }
    raw
}

fn agrees(node: &ReductionNode, record: &Value) -> bool {
    encode_reduction_node(node).unwrap() == bytes(&record[0])
        && compute_reduction_node_root(node).unwrap().as_slice() == bytes(&record[1])
}

fn compare(report: &Node115RootReport, name: &str, reference: &Value, delayed: Option<&Value>) {
    assert_eq!(report.locus_children().len(), 16);
    assert_eq!(report.slots().len(), 59);
    let mut failures = vec![];
    for child in report.locus_children() {
        if !child
            .capture
            .is_some_and(|v| agrees(v, &reference["locus"][child.index]))
        {
            failures.push(format!("0.{} {}", child.index, child.field));
        }
    }
    for slot in report.slots() {
        let expected = match slot.index {
            31 if name == "cold" => &reference["cold"],
            41 if delayed.is_some() => delayed.unwrap(),
            i => &reference["slots"][i],
        };
        if !matches!(slot.capture,Some(CaptureSlot::Value(v)) if agrees(v,expected)) {
            failures.push(format!("{} {}", slot.index, slot.field));
        }
    }
    assert!(
        failures.is_empty(),
        "{name} missing or different {failures:?}"
    );
    assert_eq!(
        report.compute_state_root().unwrap().as_slice(),
        bytes(&reference["roots"][name]),
        "{name}"
    );
}

#[test]
fn all_inputs_match_with_uninitialized_header_caches() {
    let doc: Value = serde_json::from_str(REFERENCE).unwrap();
    let report = Node115RootReport::from_compact_exchange(&image(false), 41).unwrap();
    compare(&report, "cold", &doc, None);
}

#[test]
fn all_inputs_match_with_a_cached_header_and_two_absent_headers() {
    let doc: Value = serde_json::from_str(REFERENCE).unwrap();
    let report = Node115RootReport::from_compact_exchange(&image(true), 41).unwrap();
    compare(&report, "sealed", &doc, None);
}

#[test]
fn all_slots_match_with_92_actions_in_a_wrapping_schedule_or_tree() {
    let doc: Value = serde_json::from_str(REFERENCE).unwrap();
    let delayed: Value = serde_json::from_str(DELAYED).unwrap();
    for (order, (name, mask)) in [("forward", 0usize), ("reverse", 7)]
        .into_iter()
        .enumerate()
    {
        let mut raw = image(true);
        let field = &delayed["fields"][mask];
        raw[0x40c0..0x4138].copy_from_slice(&bytes(&field[0]));
        let mut parts = BTreeMap::new();
        for row in delayed["samples"].as_array().unwrap().iter().chain([field]) {
            for chunk in row[1].as_array().unwrap() {
                assert!(
                    parts
                        .insert(chunk[0].as_u64().unwrap(), bytes(&chunk[1]))
                        .is_none()
                );
            }
        }
        let queue = bytes(&delayed["queues"][order]);
        let start = delayed["queue_base"].as_u64().unwrap();
        let split = 39 * 328;
        let mut refs: BTreeMap<_, _> = parts.iter().map(|(&p, buf)| (p, buf.as_slice())).collect();
        assert!(refs.insert(start, &queue[..split]).is_none());
        let suffix = start + split as u64;
        assert!(refs.insert(suffix, &queue[split..]).is_none());
        let report =
            Node115RootReport::from_compact_exchange_with_allocations(&raw, 41, &refs).unwrap();
        compare(&report, name, &doc, Some(&delayed["roots"][order]));
        refs.remove(&suffix);
        let missing =
            Node115RootReport::from_compact_exchange_with_allocations(&raw, 41, &refs).unwrap();
        assert_eq!(
            missing.missing_slots().map(|s| s.index).collect::<Vec<_>>(),
            vec![41]
        );
        assert!(missing.compute_state_root().is_err());
    }
}
