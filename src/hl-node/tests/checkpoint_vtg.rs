//! Compare candidate and map-key projections with #115 collector images.
//! A sample is a P prefix (remaining bytes zero) and its synthetic buffers.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{
    CaptureSlot, ReductionNode, compute_reduction_node_root, encode_reduction_node,
};
use serde_json::Value;
use std::collections::BTreeMap;

const VTG: usize = 0x3d40;
const SMALL: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-small-fields/oracle.json");

fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&hex[p..p + 2], 16).unwrap())
        .collect()
}

fn put(b: &mut [u8], at: usize, word: u64) {
    b[at..at + 8].copy_from_slice(&word.to_le_bytes());
}
fn ring(b: &mut [u8], offset: usize, id: u64, len: u64) {
    put(b, offset, len);
    put(b, offset + 8, id);
    put(b, offset + 24, len);
}

fn report(samples: &[Value], keys: bool) -> Node115RootReport {
    let mut image = vec![0; 0x42c8];
    put(&mut image, 0x28, 41);
    put(&mut image, 0x4270, 37);
    let n = samples.len() as u64;
    let mut buffers = BTreeMap::new();
    let stride = if keys { 0x130 } else { 0x110 };
    let mut rows = vec![0; stride * samples.len()];
    for (raw, sample) in rows.chunks_exact_mut(stride).zip(samples) {
        let data = bytes(sample[0].as_str().unwrap());
        assert!(data.len() <= 240);
        raw[..data.len()].copy_from_slice(&data);
        for entry in sample[1].as_array().unwrap() {
            let id = entry[0].as_u64().unwrap();
            assert!(id > 2);
            assert!(
                buffers
                    .insert(id, bytes(entry[1].as_str().unwrap()))
                    .is_none()
            );
        }
    }
    if keys {
        ring(&mut image, VTG + 24, 1, 1);
        let mut record = vec![0; 0x110];
        put(&mut record, 0, 0x86);
        ring(&mut record, 0xf0, 2, n);
        buffers.insert(1, record);
        buffers.insert(2, rows);
    } else {
        ring(&mut image, VTG + 24, 1, n);
        buffers.insert(1, rows);
    }
    let data = buffers.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    Node115RootReport::from_compact_exchange_with_allocations(&image, 41, &data).unwrap()
}

fn subtree(report: &Node115RootReport, keys: bool) -> &ReductionNode {
    let Some(CaptureSlot::Value(top)) = report.slots().nth(32).unwrap().capture else {
        panic!("missing slot 32")
    };
    let mut node = top;
    for index in [2, 1, u64::from(keys), 0] {
        let ReductionNode::Nested(children) = node else {
            panic!("expected branch")
        };
        node = &children
            .iter()
            .find(|row| row.index == index)
            .unwrap()
            .value;
    }
    node
}

fn compare(oracle: &str, cases: usize) {
    let doc: Value = serde_json::from_str(oracle).unwrap();
    let all = doc["cases"].as_object().unwrap();
    assert_eq!(all.len(), cases);
    for (indices, expected) in all {
        let input: Vec<_> = indices
            .split(',')
            .map(|i| doc["samples"][i.parse::<usize>().unwrap()].clone())
            .collect();
        for keys in [false, true] {
            let capture = report(&input, keys);
            let node = subtree(&capture, keys);
            assert_eq!(
                encode_reduction_node(node).unwrap(),
                bytes(expected[0].as_str().unwrap()),
                "sample {indices}, keys={keys}"
            );
            assert_eq!(
                compute_reduction_node_root(node).unwrap().as_slice(),
                bytes(expected[1].as_str().unwrap()),
                "sample {indices}, keys={keys}"
            );
            assert!(capture.compute_state_root().is_ok());
        }
    }
}

#[test]
fn fixed_tags_and_word_pairs_match_the_interpreted_collector() {
    compare(SMALL, 39);
}

fn reject(raw: &[u8]) {
    let hex = raw.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let input = [serde_json::json!([hex, []])];
    for keys in [false, true] {
        let report = report(&input, keys);
        assert!(report.slots().nth(32).unwrap().capture.is_none());
        assert!(report.compute_state_root().is_err());
    }
}

#[test]
fn invalid_inner_discriminants_leave_the_tracker_unavailable() {
    for (variant, offset, bad) in [
        (0x50, 72, 4),
        (0x52, 8, 3),
        (0x5d, 56, 4),
        (0x63, 8, 2),
        (0x68, 8, 4),
        (0x6a, 8, 4),
    ] {
        for invalid in [bad, u64::MAX] {
            let mut b = [0; 240];
            put(&mut b, 0, 0x14 + variant);
            put(&mut b, offset, invalid);
            reject(&b);
        }
    }
}

const MAPS: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-map-inputs/oracle.json");

#[test]
fn ten_map_arms_match_the_collector_for_ring_and_tree_inputs() {
    compare(MAPS, 73);
}

fn invalid_sample(sample: &Value) {
    for keys in [false, true] {
        let failed = report(std::slice::from_ref(sample), keys);
        assert!(failed.slots().nth(32).unwrap().capture.is_none());
        assert!(failed.compute_state_root().is_err());
    }
}

fn hex_bytes(b: &[u8]) -> Value {
    Value::String(b.iter().map(|v| format!("{v:02x}")).collect())
}

#[test]
fn malformed_map_fields_invalidate_the_tracker() {
    let doc: Value = serde_json::from_str(MAPS).unwrap();
    let samples = doc["samples"].as_array().unwrap();
    assert_eq!(samples.len(), 60);
    for group in samples.chunks_exact(6) {
        // Eleven ordered pairs with a wrapping head. The backing allocation
        // follows the key buffers. Drop a byte, then repeat the first key.
        let mut short = group[4].clone();
        let fill = short[1].as_array_mut().unwrap();
        let ring = fill.last_mut().unwrap();
        let mut raw = bytes(ring[1].as_str().unwrap());
        let stride = raw.len() / 12;
        let key = match stride {
            16 => 8,
            21 => 20,
            32 => 24,
            33 => 32,
            _ => panic!(),
        };
        ring[1] = hex_bytes(&raw[..raw.len() - 1]);
        invalid_sample(&short);
        // The first string is empty. Copying its header does not alias
        // storage, so this also checks equality of the decoded keys.
        raw.copy_within(11 * stride..11 * stride + key, 0);
        let mut duplicate = group[4].clone();
        duplicate[1].as_array_mut().unwrap().last_mut().unwrap()[1] = hex_bytes(&raw);
        invalid_sample(&duplicate);
        let mut missing = group[5].clone();
        missing[1].as_array_mut().unwrap().pop();
        invalid_sample(&missing);
        let mut count = group[5].clone();
        let mut head = bytes(count[0].as_str().unwrap());
        assert_eq!(head[32], 11);
        head[32] = 10;
        count[0] = hex_bytes(&head);
        invalid_sample(&count);
    }
}

const SEQUENCES: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-sequences/oracle.json");

#[test]
fn name_pairs_vectors_and_native_sets_match_the_collector() {
    compare(SEQUENCES, 29);
}

#[test]
fn sequence_lengths_allocations_and_tree_links_are_checked() {
    let doc: Value = serde_json::from_str(SEQUENCES).unwrap();
    let samples = doc["samples"].as_array().unwrap();
    assert_eq!(samples.len(), 24);
    for group in samples.chunks_exact(6) {
        let mut bad = group[4].clone();
        let fill = bad[1].as_array_mut().unwrap();
        let largest = fill
            .iter_mut()
            .max_by_key(|row| row[1].as_str().unwrap().len())
            .unwrap();
        let data = bytes(largest[1].as_str().unwrap());
        largest[1] = hex_bytes(&data[..data.len() - 1]);
        invalid_sample(&bad);
        let mut short = group[5].clone();
        let mut raw = bytes(short[0].as_str().unwrap());
        raw.resize(240, 0);
        let offset = if raw[0] == 0x1a { 48 } else { 24 };
        put(&mut raw, offset, u64::MAX);
        short[0] = hex_bytes(&raw);
        invalid_sample(&short);
    }
    let mut tree = samples[11].clone();
    let mut child = bytes(tree[1][1][1].as_str().unwrap());
    put(&mut child, 0, 0);
    tree[1][1][1] = hex_bytes(&child);
    invalid_sample(&tree);
    let mut duplicate = samples[10].clone();
    let mut data = bytes(duplicate[1][0][1].as_str().unwrap());
    data.copy_within(8..12, 12);
    duplicate[1][0][1] = hex_bytes(&data);
    invalid_sample(&duplicate);
    let mut alias = samples[21].clone();
    let mut raw = bytes(alias[0].as_str().unwrap());
    raw.copy_within(16..24, 40);
    alias[0] = hex_bytes(&raw);
    invalid_sample(&alias);
}

const RECORDS: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-record-fields/oracle.json");

#[test]
fn nested_optional_words_match_the_collector() {
    compare(RECORDS, 40);
}

#[test]
fn invalid_record_tags_reject_both_projection_paths() {
    for (arm, offset, first_invalid) in [(0x1e, 8, 3), (0x1e, 48, 3), (0x56, 8, 4)] {
        for bad in [first_invalid, u64::MAX] {
            let mut raw = [0; 240];
            put(&mut raw, 0, 0x14 + arm);
            put(&mut raw, offset, bad);
            reject(&raw);
        }
    }
}

const GROUPS: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-list-fields/oracle.json");
#[test]
fn nested_descriptors_preserve_the_list_runner_order() {
    compare(GROUPS, 89);
}

#[test]
fn damaged_inner_buffers_and_unknown_ordinals_drop_the_entire_slot() {
    let doc: Value = serde_json::from_str(GROUPS).unwrap();
    for index in [15, 21, 85] {
        let sample = &doc["samples"][index];
        for i in 0..sample[1].as_array().unwrap().len() {
            let mut bad = sample.clone();
            bad[1].as_array_mut().unwrap().remove(i);
            invalid_sample(&bad);
        }
        let mut alias = sample.clone();
        let mut head = bytes(sample[0].as_str().unwrap());
        let pos = match index {
            15 => 48,
            21 => 16,
            _ => 32,
        };
        head.copy_within(pos..pos + 8, pos + 24);
        alias[0] = hex_bytes(&head);
        invalid_sample(&alias);
    }
    for (index, pos) in [(15, 111), (21, 60)] {
        let mut sample = doc["samples"][index].clone();
        let mut raw = bytes(sample[0].as_str().unwrap());
        raw.resize(240, 0);
        raw[pos] = 3;
        sample[0] = hex_bytes(&raw);
        invalid_sample(&sample);
    }
}

const NESTED_MAPS: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-nested-maps/oracle.json");

#[test]
fn nested_map_values_and_six_way_choice_match_the_collector() {
    compare(NESTED_MAPS, 29);
}

#[test]
fn malformed_nested_records_trees_and_choice_tags_leave_no_capture() {
    let doc: Value = serde_json::from_str(NESTED_MAPS).unwrap();
    for index in [5, 6, 23, 24, 25, 26] {
        let sample = &doc["samples"][index];
        for i in 0..sample[1].as_array().unwrap().len() {
            let mut lost = sample.clone();
            lost[1].as_array_mut().unwrap().remove(i);
            invalid_sample(&lost);
        }
    }
    for bad in [7, u64::MAX] {
        let mut b = [0; 240];
        put(&mut b, 0, 0x14 + 0x4b);
        put(&mut b, 8, (1 << 63) | bad);
        reject(&b);
    }
    let mut choice = doc["samples"][23].clone();
    let mut raw = bytes(choice[0].as_str().unwrap());
    raw[50] = 4;
    choice[0] = hex_bytes(&raw);
    invalid_sample(&choice);
    for v in [1, 2] {
        let mut bad = doc["samples"][23].clone();
        let values = bad[1].as_array_mut().unwrap().last_mut().unwrap();
        let mut bytes = bytes(values[1].as_str().unwrap());
        // A wrapped ring of two one-byte keys in 56-byte entries.
        assert_eq!(bytes.len(), 3 * 56);
        bytes[0] = if v == 1 { 2 } else { bytes[112] };
        values[1] = hex_bytes(&bytes);
        invalid_sample(&bad);
    }
}

const VOTE_P: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-vote-projections/oracle.json");

#[test]
fn inner_votes_and_optional_outer_votes_accumulate_before_hashing() {
    compare(VOTE_P, 104);
}

#[test]
fn vote_inputs_reject_unavailable_buffers_and_reserved_arms() {
    let doc: Value = serde_json::from_str(VOTE_P).unwrap();
    let samples = doc["samples"].as_array().unwrap();
    assert_eq!(samples.len(), 65);
    for sample in samples {
        let allocation = sample[1].as_array().unwrap();
        if !allocation.is_empty() {
            let mut bad = sample.clone();
            bad[1].as_array_mut().unwrap().pop();
            invalid_sample(&bad);
        }
    }
    const HIGH: u64 = 1 << 63;
    for (index, word) in [
        (0x54, HIGH + 8),
        (0x54, HIGH + 13),
        (0x54, u64::MAX),
        (0x5e, HIGH + 8),
        (0x5e, HIGH + 18),
        (0x5e, HIGH + 21),
        (0x5e, u64::MAX),
    ] {
        let mut raw = [0; 240];
        put(&mut raw, 0, 0x14 + index);
        put(&mut raw, 8, word);
        reject(&raw);
    }
}

const THREE_WAY: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-three-way/oracle.json");

#[test]
fn three_way_payload_and_following_address_match_the_collector() {
    compare(THREE_WAY, 38);
}

#[test]
fn three_way_alt_rejects_missing_and_invalid_nested_fields() {
    let doc: Value = serde_json::from_str(THREE_WAY).unwrap();
    for index in [1, 33] {
        for i in 0..2 {
            let mut bad = doc["samples"][index].clone();
            bad[1].as_array_mut().unwrap().remove(i);
            invalid_sample(&bad);
        }
    }
    let mut raw = [0; 240];
    put(&mut raw, 0, 0x14 + 0x27);
    put(&mut raw, 8, (1 << 63) + 2);
    reject(&raw);
    for pos in [80, 86] {
        let mut bad = doc["samples"][33].clone();
        let mut b = bytes(bad[0].as_str().unwrap());
        b[pos] = 2;
        bad[0] = hex_bytes(&b);
        invalid_sample(&bad);
    }
}

const INLINE: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-inline-choice/oracle.json");

#[test]
fn twenty_low_words_project_eighteen_inner_cases() {
    compare(INLINE, 453);
}

#[test]
fn all_p_indices_have_positive_collector_oracles() {
    use std::collections::BTreeSet;
    let old = include_str!("../../../research/work-items/RE-009-node115-vtg-p-variants/oracle.tsv");
    let mut variants = BTreeSet::new();
    for row in old.lines().filter(|line| line.starts_with("p\t")) {
        for item in row.split('\t').nth(1).unwrap().split(';') {
            variants.insert(u64::from_str_radix(item.split_once(':').unwrap().0, 16).unwrap());
        }
    }
    assert_eq!(variants.len(), 80);
    for file in [
        SMALL,
        MAPS,
        SEQUENCES,
        RECORDS,
        GROUPS,
        NESTED_MAPS,
        VOTE_P,
        THREE_WAY,
        INLINE,
    ] {
        let doc: Value = serde_json::from_str(file).unwrap();
        for (i, sample) in doc["samples"].as_array().unwrap().iter().enumerate() {
            assert!(doc["cases"][i.to_string()].is_array());
            let mut prefix = bytes(sample[0].as_str().unwrap());
            prefix.resize(8, 0);
            let word = u64::from_le_bytes(prefix.try_into().unwrap());
            variants.insert(word.checked_sub(0x14).unwrap_or(0x4d));
        }
    }
    assert_eq!(variants, (0..114).collect());
}

#[test]
fn inner_choice_refuses_unknown_ordinals_missing_buffers_and_the_spare_tag() {
    let doc: Value = serde_json::from_str(INLINE).unwrap();
    let last = &doc["samples"][255];
    assert_eq!(last[1].as_array().unwrap().len(), 7);
    for i in 0..7 {
        let mut bad = last.clone();
        bad[1].as_array_mut().unwrap().remove(i);
        invalid_sample(&bad);
    }
    let mut alias = last.clone();
    let mut data = bytes(alias[0].as_str().unwrap());
    data.copy_within(96..104, 120);
    alias[0] = hex_bytes(&data);
    invalid_sample(&alias);
    let mut raw = [0; 240];
    put(&mut raw, 0, 10);
    put(&mut raw, 8, 1 << 63);
    for ordinal in [4, 255] {
        raw[40] = ordinal;
        reject(&raw);
    }
    // 0x61 dispatches to the same P arm, but does not name an
    // inner case of the second table.
    put(&mut raw, 0, 0x61);
    reject(&raw);
}

const DELAYED: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-shared-actions/oracle.json");

fn action_report(samples: &[Value]) -> Node115RootReport {
    let mut image = vec![0; 0x42c8];
    put(&mut image, 0x28, 41);
    put(&mut image, 0x4270, 37);
    let n = samples.len() as u64;
    let mut buffers = BTreeMap::new();
    let mut rows = vec![0; 328 * samples.len()];
    for (raw, sample) in rows.chunks_exact_mut(328).zip(samples) {
        let data = bytes(sample[0].as_str().unwrap());
        assert!(data.len() <= 240);
        raw[16..16 + data.len()].copy_from_slice(&data);
        for entry in sample[1].as_array().unwrap() {
            let id = entry[0].as_u64().unwrap();
            assert!(id > 2);
            assert!(
                buffers
                    .insert(id, bytes(entry[1].as_str().unwrap()))
                    .is_none()
            );
        }
    }
    ring(&mut image, 0x40c0, 1, 1);
    let mut schedule = vec![0; 40];
    put(&mut schedule, 16, n);
    put(&mut schedule, 24, 2);
    put(&mut schedule, 32, n);
    buffers.insert(1, schedule);
    buffers.insert(2, rows);
    let data = buffers.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    Node115RootReport::from_compact_exchange_with_allocations(&image, 41, &data).unwrap()
}
fn compare_action(oracle: &str, shared: bool) -> usize {
    let doc: Value = serde_json::from_str(oracle).unwrap();
    let all = doc["cases"].as_object().unwrap();
    for (indices, expected) in all {
        let input: Vec<_> = indices
            .split(',')
            .map(|i| doc["samples"][i.parse::<usize>().unwrap()].clone())
            .collect();
        let report = action_report(&input);
        let Some(CaptureSlot::Value(top)) = report.slots().nth(41).unwrap().capture else {
            panic!("missing slot 41 for {indices}")
        };
        let mut node = top;
        for index in [0, 1, 0, 1].into_iter().chain(shared.then_some(20)) {
            let ReductionNode::Nested(children) = node else {
                panic!("expected action branch")
            };
            node = &children
                .iter()
                .find(|row| row.index == index)
                .unwrap()
                .value;
        }
        assert_eq!(
            encode_reduction_node(node).unwrap(),
            bytes(expected[0].as_str().unwrap()),
            "{indices}"
        );
        assert_eq!(
            compute_reduction_node_root(node).unwrap().as_slice(),
            bytes(expected[1].as_str().unwrap()),
            "{indices}"
        );
    }
    all.len()
}

#[test]
fn delayed_units_and_shared_payloads_match_the_action_visitor() {
    assert_eq!(compare_action(DELAYED, false), 10);
}
#[test]
fn delayed_shared_values_reproduce_the_vtg_collectors() {
    for oracle in [
        SMALL,
        MAPS,
        SEQUENCES,
        RECORDS,
        GROUPS,
        NESTED_MAPS,
        VOTE_P,
        THREE_WAY,
        INLINE,
    ] {
        assert!(compare_action(oracle, true) > 0);
    }
}

#[test]
fn fifteen_fixed_action_layouts_follow_the_native_column_order() {
    let oracle = include_str!(
        "../../../research/work-items/RE-009-node115-delayed-fixed-fields/oracle.json"
    );
    assert_eq!(compare_action(oracle, false), 52);
}

const ACTION_TEXT: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-string-fields/oracle.json");

#[test]
fn delayed_owned_buffers_and_inline_options_match_all_visitor_lists() {
    assert_eq!(compare_action(ACTION_TEXT, false), 137);
}

#[test]
fn malformed_owned_fields_invalidate_the_delayed_action() {
    let doc: Value = serde_json::from_str(ACTION_TEXT).unwrap();
    let sample = |tag: u8| {
        doc["samples"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| {
                bytes(s[0].as_str().unwrap())[0] == 0x86 + tag
                    && !s[1].as_array().unwrap().is_empty()
            })
            .unwrap()
            .clone()
    };
    let reject = |s: Value| {
        assert!(
            action_report(&[s])
                .slots()
                .nth(41)
                .unwrap()
                .capture
                .is_none()
        )
    };
    let mut missing = sample(29);
    missing[1].as_array_mut().unwrap().pop();
    reject(missing);
    let mut short = sample(8);
    short[1][0][1] = Value::String("00".into());
    reject(short);
    let mut reused = sample(55);
    let first = reused[0].as_str().unwrap()[32..48].to_owned();
    let mut raw = reused[0].as_str().unwrap().to_owned();
    raw.replace_range(80..96, &first);
    reused[0] = Value::String(raw);
    reject(reused);
    for (tag, at) in [(49, 89), (74, 32)] {
        let mut invalid = sample(tag);
        let mut raw = invalid[0].as_str().unwrap().to_owned();
        let i = 2 * (8 + at);
        raw.replace_range(i..i + 2, "04");
        invalid[0] = Value::String(raw);
        reject(invalid);
    }
}

const ACTION_TAGGED: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-tagged-fields/oracle.json");

#[test]
fn tagged_delayed_actions_emit_only_the_selected_payloads() {
    assert_eq!(compare_action(ACTION_TAGGED, false), 76);
}

#[test]
fn invalid_action_ordinals_and_option_discriminants_discard_the_slot() {
    let doc: Value = serde_json::from_str(ACTION_TAGGED).unwrap();
    for (tag, offset, bad) in [
        (23u8, 0, 2),
        (43, 0, 3),
        (43, 1, 3),
        (45, 64, 6),
        (50, 73, 3),
        (56, 24, 4),
        (60, 0, 3),
        (66, 8, 2),
        (67, 0, 3),
        (71, 68, 2),
        (77, 60, 5),
        (78, 0, 5),
        (83, 64, 6),
    ] {
        let mut value = doc["samples"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| bytes(s[0].as_str().unwrap())[0] == 0x86 + tag)
            .unwrap()
            .clone();
        let mut raw = value[0].as_str().unwrap().to_owned();
        let index = 2 * (8 + offset);
        raw.replace_range(index..index + 2, &format!("{bad:02x}"));
        value[0] = Value::String(raw);
        assert!(
            action_report(&[value])
                .slots()
                .nth(41)
                .unwrap()
                .capture
                .is_none(),
            "tag {tag}, offset {offset}"
        );
    }
}

const ACTION_SETS: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-record-sets/oracle.json");

#[test]
fn delayed_record_sets_and_signature_fields_match_the_visitor() {
    assert_eq!(compare_action(ACTION_SETS, false), 39);
}

#[test]
fn delayed_set_rejects_invalid_counts_ownership_and_parent_links() {
    let doc: Value = serde_json::from_str(ACTION_SETS).unwrap();
    for sample in doc["samples"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s[1].as_array().unwrap().len() == 3)
    {
        let reject = |s: Value| {
            assert!(
                action_report(&[s])
                    .slots()
                    .nth(41)
                    .unwrap()
                    .capture
                    .is_none()
            )
        };
        let mut missing = sample.clone();
        missing[1].as_array_mut().unwrap().pop();
        reject(missing);
        for (node, at) in [(0, 0x21a), (1, 0x210), (2, 0x218)] {
            let mut altered = sample.clone();
            let mut data = altered[1][node][1].as_str().unwrap().to_owned();
            data.replace_range(2 * at..2 * at + 2, "ff");
            altered[1][node][1] = Value::String(data);
            reject(altered);
        }
        let mut cycle = sample.clone();
        let mut root = cycle[1][0][1].as_str().unwrap().to_owned();
        let id = cycle[0].as_str().unwrap()[16..32].to_owned();
        root.replace_range(0x440..0x450, &id);
        cycle[1][0][1] = Value::String(root);
        reject(cycle);
    }
}

const ACTION_MAPS: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-map-columns/oracle.json");

#[test]
fn delayed_vector_set_and_map_columns_match_single_and_interleaved_visits() {
    assert_eq!(compare_action(ACTION_MAPS, false), 37);
}

#[test]
fn short_nested_action_allocations_discard_the_capture() {
    let doc: Value = serde_json::from_str(ACTION_MAPS).unwrap();
    let mut checked = 0;
    for sample in doc["samples"].as_array().unwrap() {
        for i in 0..sample[1].as_array().unwrap().len() {
            let mut changed = sample.clone();
            changed[1][i][1] = Value::String(String::new());
            assert!(
                action_report(&[changed])
                    .slots()
                    .nth(41)
                    .unwrap()
                    .capture
                    .is_none()
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 32);
}

const ACTION_OPTIONAL: &str = include_str!(
    "../../../research/work-items/RE-009-node115-delayed-optional-buffers/oracle.json"
);

#[test]
fn delayed_optional_pairs_and_nested_buffers_follow_the_visitor() {
    assert_eq!(compare_action(ACTION_OPTIONAL, false), 48);
}
#[test]
fn delayed_optional_fields_require_all_selected_storage() {
    let doc: Value = serde_json::from_str(ACTION_OPTIONAL).unwrap();
    let mut count = 0;
    for sample in doc["samples"].as_array().unwrap() {
        if sample[1].as_array().unwrap().is_empty() {
            continue;
        }
        let mut missing = sample.clone();
        missing[1] = Value::Array(vec![]);
        assert!(
            action_report(&[missing])
                .slots()
                .nth(41)
                .unwrap()
                .capture
                .is_none()
        );
        count += 1;
    }
    assert_eq!(count, 26);
}

const SHARED_RECORDS: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-order-lists/oracle.json");

#[test]
fn delayed_records_reuse_the_same_projection_in_the_three_outer_visitors() {
    assert_eq!(compare_action(SHARED_RECORDS, false), 62);
}

#[test]
fn delayed_record_columns_require_a_valid_arm_and_backing_storage() {
    let doc: Value = serde_json::from_str(SHARED_RECORDS).unwrap();
    let mut count = 0;
    for sample in doc["samples"].as_array().unwrap() {
        for i in 0..sample[1].as_array().unwrap().len() {
            let mut short = sample.clone();
            let data = short[1][i][1].as_str().unwrap();
            short[1][i][1] = Value::String(data[..data.len() - 2].to_owned());
            assert!(
                action_report(&[short])
                    .slots()
                    .nth(41)
                    .unwrap()
                    .capture
                    .is_none()
            );
            count += 1;
        }
    }
    assert_eq!(count, 30);
    for (i, offset, bad) in [
        (16, 0, 2),
        (16, 24 + 9, 3),
        (18, 24, 5),
        (16, 24 + 36, 2),
        (32, 80, 4),
    ] {
        let mut altered = doc["samples"][i as usize].clone();
        let mut raw = altered[0].as_str().unwrap().to_owned();
        let p = 2 * (8 + offset);
        raw.replace_range(p..p + 2, &format!("{bad:02x}"));
        altered[0] = Value::String(raw);
        assert!(
            action_report(&[altered])
                .slots()
                .nth(41)
                .unwrap()
                .capture
                .is_none()
        );
    }
}

const BOXED_ACTIONS: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-boxed-action/oracle.json");

fn boxed_chain(depth: u64) -> Value {
    let mut header = vec![0u8; 240];
    put(&mut header, 0, 0x86 + 52);
    put(&mut header, 32, 3);
    let mut buffers = Vec::new();
    for i in 0..depth {
        let mut next = header.clone();
        if i + 1 == depth {
            put(&mut next, 0, 0x86);
        } else {
            put(&mut next, 32, i + 4);
        }
        buffers.push(serde_json::json!([i + 3, hex_bytes(&next)]));
    }
    serde_json::json!([hex_bytes(&header), buffers])
}

#[test]
fn delayed_indirect_actions_match_the_collector_and_accept_bounded_chains() {
    assert_eq!(compare_action(BOXED_ACTIONS, false), 15);
    let capture = action_report(&[boxed_chain(32)]);
    let Some(CaptureSlot::Value(node)) = capture.slots().nth(41).unwrap().capture else {
        panic!("missing slot 41")
    };
    encode_reduction_node(node).unwrap();
}

#[test]
fn delayed_indirect_actions_reject_missing_short_and_repeated_allocations() {
    let doc: Value = serde_json::from_str(BOXED_ACTIONS).unwrap();
    let reject = |rows: &[Value]| {
        assert!(
            action_report(rows)
                .slots()
                .nth(41)
                .unwrap()
                .capture
                .is_none()
        )
    };
    let mut count = 0;
    for sample in doc["samples"].as_array().unwrap() {
        for i in 0..sample[1].as_array().unwrap().len() {
            let mut short = sample.clone();
            let data = short[1][i][1].as_str().unwrap();
            short[1][i][1] = Value::String(data[..data.len() - 2].to_owned());
            reject(&[short]);
            count += 1;
        }
    }
    assert_eq!(count, 50);
    let mut cycle = boxed_chain(1);
    cycle[1][0][1] = cycle[0].clone();
    reject(&[cycle]);
    let mut other = boxed_chain(1);
    other[1] = serde_json::json!([]);
    reject(&[other.clone()]);
    reject(&[boxed_chain(1), other]);
    reject(&[boxed_chain(33)]);
}

const INLINE_ACTIONS: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-inline-lists/oracle.json");

#[test]
fn delayed_three_way_and_eleven_list_actions_match_the_native_visitors() {
    assert_eq!(compare_action(INLINE_ACTIONS, false), 47);
}
#[test]
fn inline_delayed_actions_reject_unknown_tags_and_missing_text() {
    let doc: Value = serde_json::from_str(INLINE_ACTIONS).unwrap();
    let mut count = 0;
    for sample in doc["samples"].as_array().unwrap() {
        for (i, pair) in sample[1].as_array().unwrap().iter().enumerate() {
            if pair[1].as_str().unwrap().is_empty() {
                continue;
            }
            let mut missing = sample.clone();
            missing[1].as_array_mut().unwrap().remove(i);
            assert!(
                action_report(&[missing])
                    .slots()
                    .nth(41)
                    .unwrap()
                    .capture
                    .is_none()
            );
            count += 1;
        }
    }
    assert_eq!(count, 64);
    for (i, off) in [(34, 8), (35, 188)] {
        let mut input = doc["samples"][i as usize].clone();
        let mut raw = input[0].as_str().unwrap().to_owned();
        raw.replace_range(off * 2..off * 2 + 2, "02");
        input[0] = Value::String(raw);
        assert!(
            action_report(&[input])
                .slots()
                .nth(41)
                .unwrap()
                .capture
                .is_none()
        );
    }
}
const DELAYED_SIXTEEN: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-sixteen-arms/oracle.json");

#[test]
fn delayed_sparse_records_keep_each_payload_column_and_order() {
    assert_eq!(compare_action(DELAYED_SIXTEEN, false), 83);
}

#[test]
fn delayed_sparse_records_require_valid_tags_and_complete_allocations() {
    let doc: Value = serde_json::from_str(DELAYED_SIXTEEN).unwrap();
    let mut count = 0;
    for sample in doc["samples"].as_array().unwrap() {
        for i in 0..sample[1].as_array().unwrap().len() {
            let mut short = sample.clone();
            let data = short[1][i][1].as_str().unwrap();
            short[1][i][1] = Value::String(data[..data.len() - 2].to_owned());
            assert!(
                action_report(&[short])
                    .slots()
                    .nth(41)
                    .unwrap()
                    .capture
                    .is_none()
            );
            count += 1;
        }
    }
    assert_eq!(count, 49);
    for tag in [(1u64 << 63) + 8, (1u64 << 63) + 16, u64::MAX] {
        let mut changed = doc["samples"][32].clone();
        let mut data = changed[0].as_str().unwrap().to_owned();
        data.replace_range(16..32, &format!("{:016x}", tag.swap_bytes()));
        changed[0] = Value::String(data);
        assert!(
            action_report(&[changed])
                .slots()
                .nth(41)
                .unwrap()
                .capture
                .is_none()
        );
    }
}
const DELAYED_VOTES: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-shared-table/oracle.json");

#[test]
fn delayed_actions_enter_the_same_nested_vote_table_at_distinct_offsets() {
    assert_eq!(compare_action(DELAYED_VOTES, false), 164);
}

#[test]
fn delayed_votes_reject_incomplete_storage_and_invalid_choices() {
    let doc: Value = serde_json::from_str(DELAYED_VOTES).unwrap();
    let mut count = 0;
    for sample in doc["samples"].as_array().unwrap() {
        for i in 0..sample[1].as_array().unwrap().len() {
            let mut short = sample.clone();
            let data = short[1][i][1].as_str().unwrap();
            short[1][i][1] = Value::String(data[..data.len() - 2].to_owned());
            assert!(
                action_report(&[short])
                    .slots()
                    .nth(41)
                    .unwrap()
                    .capture
                    .is_none()
            );
            count += 1;
        }
    }
    assert_eq!(count, 670);
    for (i, at, bad) in [
        (0, 8, 18),
        (0, 8, 20),
        (76, 32, 13),
        (76, 32, 8),
        (28, 8 + 8 + 104, 2),
    ] {
        let mut changed = doc["samples"][i as usize].clone();
        let mut data = changed[0].as_str().unwrap().to_owned();
        data.replace_range(
            2 * at..2 * at + 16,
            &format!("{:016x}", ((1u64 << 63) + bad).swap_bytes()),
        );
        changed[0] = Value::String(data);
        assert!(
            action_report(&[changed])
                .slots()
                .nth(41)
                .unwrap()
                .capture
                .is_none()
        );
    }
}
const DELAYED_68: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-action-68/oracle.json");

#[test]
fn action_68_routes_every_arm_and_its_two_deeper_tables() {
    assert_eq!(compare_action(DELAYED_68, false), 129);
}

#[test]
fn action_68_rejects_invalid_selectors_and_truncated_buffers() {
    let doc: Value = serde_json::from_str(DELAYED_68).unwrap();
    let mut count = 0;
    for sample in doc["samples"].as_array().unwrap() {
        for i in 0..sample[1].as_array().unwrap().len() {
            let mut short = sample.clone();
            let data = short[1][i][1].as_str().unwrap();
            short[1][i][1] = Value::String(data[..data.len() - 2].to_owned());
            assert!(
                action_report(&[short])
                    .slots()
                    .nth(41)
                    .unwrap()
                    .capture
                    .is_none()
            );
            count += 1;
        }
    }
    assert_eq!(count, 306);
    for (i, at, bad) in [
        (0, 8, 18),
        (4, 8 + 64 + 52, 3),
        (64, 8 + 56 + 32, 2),
        (68, 16, 8),
        (88, 16, 5),
    ] {
        let mut changed = doc["samples"][i as usize].clone();
        let mut data = changed[0].as_str().unwrap().to_owned();
        if i == 88 {
            data.replace_range(2 * at..2 * at + 16, "0500000000000080");
        } else {
            data.replace_range(2 * at..2 * at + 2, &format!("{bad:02x}"));
        }
        changed[0] = Value::String(data);
        assert!(
            action_report(&[changed])
                .slots()
                .nth(41)
                .unwrap()
                .capture
                .is_none()
        );
    }
    let mut changed = doc["samples"][47].clone();
    let mut data = changed[1][1][1].as_str().unwrap().to_owned();
    data.replace_range(2..4, "17");
    changed[1][1][1] = Value::String(data);
    assert!(
        action_report(&[changed])
            .slots()
            .nth(41)
            .unwrap()
            .capture
            .is_none()
    );
}
const ALL_DELAYED: &str =
    include_str!("../../../research/work-items/RE-009-node115-delayed-all-actions/oracle.json");

#[test]
fn all_92_logical_actions_share_one_collector_in_both_orders() {
    assert_eq!(compare_action(ALL_DELAYED, false), 11);
}

#[test]
fn full_delayed_slot_matches_the_target_across_all_eight_storage_combinations() {
    let doc: Value = serde_json::from_str(ALL_DELAYED).unwrap();
    let mut parts = BTreeMap::new();
    let samples = doc["samples"].as_array().unwrap();
    assert_eq!(samples.len(), 92);
    for sample in samples {
        for entry in sample[1].as_array().unwrap() {
            let id = entry[0].as_u64().unwrap();
            assert!(
                parts
                    .insert(id, bytes(entry[1].as_str().unwrap()))
                    .is_none()
            );
        }
    }
    let address = doc["queue_base"].as_u64().unwrap();
    let split = 39 * 328;
    assert_eq!(doc["fields"].as_array().unwrap().len(), 8);
    assert_ne!(doc["roots"][0][1], doc["roots"][1][1]);
    for order in 0..2 {
        let queue = bytes(doc["queues"][order].as_str().unwrap());
        assert_eq!(queue.len(), 92 * 328);
        let expected = &doc["roots"][order];
        for (mask, field) in doc["fields"].as_array().unwrap().iter().enumerate() {
            let mut image = vec![0; 0x42c8];
            put(&mut image, 0x28, 41);
            put(&mut image, 0x4270, 37);
            image[0x40c0..0x4138].copy_from_slice(&bytes(field[0].as_str().unwrap()));
            let mut buffers = parts.clone();
            for entry in field[1].as_array().unwrap() {
                let id = entry[0].as_u64().unwrap();
                assert!(
                    buffers
                        .insert(id, bytes(entry[1].as_str().unwrap()))
                        .is_none()
                );
            }
            let mut refs: BTreeMap<_, _> =
                buffers.iter().map(|(&k, v)| (k, v.as_slice())).collect();
            let second = address + split as u64;
            assert!(refs.insert(address, &queue[..split]).is_none());
            assert!(refs.insert(second, &queue[split..]).is_none());
            let report =
                Node115RootReport::from_compact_exchange_with_allocations(&image, 41, &refs)
                    .unwrap();
            let Some(CaptureSlot::Value(slot)) = report.slots().nth(41).unwrap().capture else {
                panic!("missing slot 41 for order {order} mask {mask}");
            };
            assert_eq!(
                encode_reduction_node(slot).unwrap(),
                bytes(expected[0].as_str().unwrap()),
                "order {order} mask {mask}"
            );
            assert_eq!(
                compute_reduction_node_root(slot).unwrap().as_slice(),
                bytes(expected[1].as_str().unwrap()),
                "order {order} mask {mask}"
            );
            for (id, short) in [
                (address, &queue[..split - 1]),
                (second, &queue[split..queue.len() - 1]),
            ] {
                let old = refs.insert(id, short).unwrap();
                let bad =
                    Node115RootReport::from_compact_exchange_with_allocations(&image, 41, &refs)
                        .unwrap();
                assert!(bad.slots().nth(41).unwrap().capture.is_none());
                refs.insert(id, old);
            }
        }
    }
}
