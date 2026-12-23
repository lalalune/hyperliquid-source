use global_constants::ChainName;
use hl_node::checkpoint_root::{Node115RootError, Node115RootReport, RootInputSource};
use hl_node::engine::{NodeBlock, NodeEngine};
use node115_abci::abci_hash::{
    CaptureSlot, ReductionNode, blake3_hash, compact_exchange::FragmentError,
};
use node115_abci_checkpoint_replay_fixture::CompactLocalRestoreError;
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

const WRITERS: &str = include_str!(
    "../../../research/work-items/RE-009-node115-checkpoint-to-root-slots/records.json"
);
const LEAVES: &str = include_str!(
    "../../../research/work-items/RE-009-node115-compact-exchange-root-fragment/reference.tsv"
);

fn compact_image() -> Vec<u8> {
    let mut bytes = vec![0; 0x42c8];
    for (offset, word) in [
        (0x28, 41u64),
        (0x4220, (-0.0f64).to_bits()),
        (0x4228, 0x1020304050607080),
        (0x4230, u64::MAX),
        (0x4238, 0.125f64.to_bits()),
        (0x4270, 37),
    ] {
        bytes[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
    }
    bytes[0x42ac..0x42b0].copy_from_slice(&[0, 1, 1, 0]);
    bytes
}

#[test]
fn every_position_agrees_with_the_pinned_writer_join() {
    let rows: Vec<serde_json::Value> = serde_json::from_str(WRITERS).unwrap();
    let report = Node115RootReport::from_compact_exchange(&compact_image(), 41).unwrap();
    let slots: Vec<_> = report.slots().collect();
    assert_eq!(slots.len(), 59);
    assert_eq!(slots[0].field, "locus");
    assert!(slots[0].capture.is_some());
    assert_eq!(rows[16]["key"], "aux");
    let fields: Vec<_> = rows.iter().filter(|r| r["scope"] == "exchange").collect();
    assert_eq!(fields.len(), 58);
    for (i, row) in fields.into_iter().enumerate() {
        let slot = slots[i + 1];
        assert_eq!(slot.index, i + 1);
        assert_eq!(row["index"], slot.index);
        assert_eq!(row["key"], slot.field);
    }
    assert_eq!(slots[58].field, "msc");
    assert!(slots.iter().all(|s| s.field != "aux"));
}

#[test]
fn compact_rows_keep_native_gaps_and_reproduce_the_reference_leaves() {
    let mut image = compact_image();
    for (tag, reference) in [(0u8, "None"), (1, "0")] {
        image[0x10e8] = tag;
        let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
        assert_eq!(report.source(), RootInputSource::CompactExchange);
        assert_eq!(report.height(), 41);
        assert_eq!(report.missing_slots().count(), 0);
        assert_eq!(
            report
                .slots()
                .filter(|s| s.capture.is_some())
                .map(|s| s.index)
                .collect::<Vec<_>>(),
            (0..59).collect::<Vec<_>>()
        );
        let text = report.to_string();
        assert!(text.contains("59/59 slots present"));
        assert!(!text.contains("[34] user_to_evm_state"));
        assert!(!text.contains("[35] multi_sig_tracker"));
        assert!(!text.contains("[31] hyper_evm"));
        assert!(!text.contains("[38] evm_enabled"));
        let mut count = 0;
        for line in LEAVES.lines() {
            let parts: Vec<_> = line.split_ascii_whitespace().collect();
            if parts[0] != reference {
                continue;
            }
            let mut path = parts[1].split('.');
            let slot = report
                .slots()
                .nth(path.next().unwrap().parse().unwrap())
                .unwrap();
            let Some(CaptureSlot::Value(mut_node)) = slot.capture else {
                panic!("missing {slot:?}")
            };
            let mut node = mut_node;
            for step in path {
                let ReductionNode::Nested(children) = node else {
                    panic!("expected branch")
                };
                let index = step.parse::<u64>().unwrap();
                node = &children.iter().find(|r| r.index == index).unwrap().value;
            }
            let ReductionNode::Leaf(digest) = node else {
                panic!("expected leaf")
            };
            assert_eq!(
                digest
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                parts[3]
            );
            count += 1;
        }
        assert_eq!(count, 10 + usize::from(tag));
    }
}

#[test]
fn one_materialized_flag_only_changes_its_own_capture() {
    let mut bytes = compact_image();
    let before = Node115RootReport::from_compact_exchange(&bytes, 41).unwrap();
    bytes[0x42ad] = 0;
    let after = Node115RootReport::from_compact_exchange(&bytes, 41).unwrap();
    let changes: Vec<_> = before
        .slots()
        .zip(after.slots())
        .filter_map(|(a, b)| (a != b).then_some((a.index, a.field)))
        .collect();
    assert_eq!(changes, [(38, "evm_enabled")]);
    assert_eq!(
        after.slots().nth(38).unwrap().capture,
        Some(&CaptureSlot::Value(ReductionNode::Leaf(blake3_hash(&[0]))))
    );
}

#[test]
fn malformed_or_wrong_height_image_does_not_yield_a_report() {
    let mut b = compact_image();
    assert!(matches!(
        Node115RootReport::from_compact_exchange(&b[..b.len() - 1], 41),
        Err(FragmentError::Restore(
            CompactLocalRestoreError::WrongSize { .. }
        ))
    ));
    assert!(matches!(
        Node115RootReport::from_compact_exchange(&b, 42),
        Err(FragmentError::Restore(
            CompactLocalRestoreError::HeightMismatch {
                expected: 42,
                actual: 41
            }
        ))
    ));
    b[0x42ad] = 2;
    assert_eq!(
        Node115RootReport::from_compact_exchange(&b, 41),
        Err(FragmentError::InvalidFlag { slot: 38, value: 2 })
    );
}

#[test]
fn local_roots_and_restart_never_supply_native_captures() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let data = std::env::temp_dir().join(format!(
        "hl-node-root-report-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&data).unwrap();
    let mut engine = NodeEngine::open_or_restore(ChainName::Local, &data).unwrap();
    let initial = engine.abci_state_root();
    let first = engine.node115_root_report();
    assert_eq!(first.height(), 0);
    assert_eq!(first.source(), RootInputSource::LocalEngine);
    assert_eq!(first.missing_slots().count(), 59);
    let Err(Node115RootError::MissingSlots(missing)) = first.compute_state_root() else {
        panic!("a local integrity root must not become a #115 root");
    };
    assert_eq!(missing.len(), 59);
    assert_eq!(missing[0].index, 0);
    assert_eq!(missing[0].field, "locus");
    assert_eq!(missing[58].index, 58);
    assert_eq!(missing[58].field, "msc");
    let root = engine
        .apply_block(NodeBlock {
            height: 1,
            round: 2,
            proposer_id: 1,
            tx_payload: b"local checkpoint".to_vec(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_ne!(initial, root);
    let report = engine.node115_root_report();
    assert_eq!(report.height(), 1);
    assert_eq!(report.missing_slots().count(), 59);
    assert!(matches!(
        report.compute_state_root(),
        Err(Node115RootError::MissingSlots(missing)) if missing.len() == 59
    ));
    assert!(
        report
            .to_string()
            .contains("#115 root unavailable at height 1 (local engine), missing 59/59 slots")
    );
    assert_eq!(engine.compute_state_root().unwrap(), root);
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let restored = NodeEngine::open_or_restore(ChainName::Local, &data).unwrap();
    assert_eq!(restored.restored_from_checkpoint(), Some(1));
    assert_eq!(restored.abci_state_root(), root);
    assert_eq!(restored.node115_root_report(), report);
    drop(restored);
    fs::remove_dir_all(data).unwrap();
}

// The six fields at the writer offsets, in physical (millis, last) order.
// All eight-byte reference hashes below come from the retained independent
// BLAKE3 vectors, including zero, unsigned high bits and non-palindromic words.
const GUARD_CASES: [(usize, usize, u64, u64); 6] = [
    (4, 0x4158, 37, 0),
    (5, 0x4168, 1, 0x1020304050607080),
    (14, 0x4178, 0x1020304050607080, u64::MAX),
    (20, 0x4188, u64::MAX, 1 << 63),
    (33, 0x4198, 1 << 63, 0xfedcba9876543210),
    (43, 0x41d8, 0xfedcba9876543210, 37),
];

fn guard_image() -> Vec<u8> {
    let mut image = compact_image();
    for (_, offset, millis, last) in GUARD_CASES {
        image[offset..offset + 8].copy_from_slice(&millis.to_le_bytes());
        image[offset + 8..offset + 16].copy_from_slice(&last.to_le_bytes());
    }
    image
}

fn reference_word(word: u64) -> ReductionNode {
    let preimage: String = word
        .to_le_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let digest = LEAVES
        .lines()
        .find_map(|line| {
            let mut parts = line.split_ascii_whitespace();
            (parts.nth(2)? == preimage).then(|| parts.next().unwrap())
        })
        .expect("independent eight-byte digest");
    ReductionNode::Leaf(std::array::from_fn(|i| {
        u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).unwrap()
    }))
}

#[test]
fn guards_use_two_distinct_raw_qwords_in_native_child_order() {
    use node115_abci::abci_hash::{ReductionRow, compact_exchange::compact_exchange_rows};
    let image = guard_image();
    let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
    for (index, _, millis, last) in GUARD_CASES {
        let expected = CaptureSlot::Value(ReductionNode::Nested(vec![
            ReductionRow {
                index: 0,
                value: reference_word(last),
            },
            ReductionRow {
                index: 1,
                value: reference_word(millis),
            },
        ]));
        assert_eq!(
            report.slots().nth(index).unwrap().capture,
            Some(&expected),
            "slot {index}"
        );
    }
    let original = compact_exchange_rows(&image, 41).unwrap();
    assert_eq!(original.len(), 13);
    for row in original {
        assert_eq!(
            report.slots().nth(row.index as usize).unwrap().capture,
            Some(&CaptureSlot::Value(row.value))
        );
    }
}

#[test]
fn each_guard_input_bit_changes_only_its_native_child() {
    let mut image = guard_image();
    let before = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
    for (index, offset, _, _) in GUARD_CASES {
        for bit in 0..128 {
            let at = offset + bit / 8;
            image[at] ^= 1 << (bit % 8);
            let after = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
            image[at] ^= 1 << (bit % 8);
            let mut changes = Vec::new();
            for (a, b) in before.slots().zip(after.slots()).filter(|(a, b)| a != b) {
                let (
                    Some(CaptureSlot::Value(ReductionNode::Nested(lhs))),
                    Some(CaptureSlot::Value(ReductionNode::Nested(rhs))),
                ) = (a.capture, b.capture)
                else {
                    panic!("unexpected slot change {}", a.index);
                };
                assert_eq!((lhs.len(), rhs.len()), (2, 2));
                for (x, y) in lhs.iter().zip(rhs) {
                    assert_eq!(x.index, y.index);
                    if x.value != y.value {
                        changes.push((a.index, x.index));
                    }
                }
            }
            assert_eq!(changes, [(index, u64::from(bit < 64))]);
        }
    }
    // The last guard is not the sixth consecutive 16-byte field.
    image[0x41a8..0x41d8].fill(0xff);
    // Only the independently captured six-word settings field occupies that gap.
    let after = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
    let changed: Vec<_> = before
        .slots()
        .zip(after.slots())
        .filter_map(|(a, b)| (a != b).then_some(a.index))
        .collect();
    assert_eq!(changed, [42]);
}

fn put_clock(image: &mut [u8], offset: usize, year: i32, day: i32, seconds: u32, fraction: u32) {
    let date = (year << 13) | (day << 4);
    image[offset..offset + 4].copy_from_slice(&date.to_le_bytes());
    image[offset + 4..offset + 8].copy_from_slice(&seconds.to_le_bytes());
    image[offset + 8..offset + 12].copy_from_slice(&fraction.to_le_bytes());
}

fn time_leaf(seconds: i64, fraction: u32) -> ReductionNode {
    let mut bytes = seconds.to_le_bytes().to_vec();
    bytes.extend_from_slice(&fraction.to_le_bytes());
    ReductionNode::Leaf(blake3_hash(&bytes))
}

#[test]
fn adjacent_clocks_hash_their_own_signed_epoch_and_raw_fraction() {
    let mut image = compact_image();
    put_clock(&mut image, 0x4288, 1970, 1, 0, 0);
    put_clock(&mut image, 0x4294, 1969, 365, 86_399, 999_999_999);
    put_clock(&mut image, 0x42a0, 2000, 60, 17, 123_456_789);
    let before = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
    for (index, sec, frac) in [
        (15, 0, 0),
        (16, -1, 999_999_999),
        (45, 951_782_417, 123_456_789),
    ] {
        assert_eq!(
            before.slots().nth(index).unwrap().capture,
            Some(&CaptureSlot::Value(time_leaf(sec, frac)))
        );
    }
    for offset in [0x4288, 0x4294, 0x42a0] {
        image[offset] |= 15;
    }
    assert_eq!(
        Node115RootReport::from_compact_exchange(&image, 41).unwrap(),
        before
    );
}

#[test]
fn both_clocks_agree_with_the_independent_slot_15_projection_on_packed_boundaries() {
    for year in [-262144, -400, -1, 0, 1, 400, 1900, 2000, 262143] {
        for day in [0, 1, 365, 366, 511] {
            let mut image = compact_image();
            for offset in [0x4288, 0x4294, 0x42a0] {
                put_clock(&mut image, offset, year, day, u32::MAX, 0xdeadbeef);
            }
            let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
            let expected = report.slots().nth(15).unwrap().capture.unwrap();
            for slot in [16, 45] {
                assert_eq!(report.slots().nth(slot).unwrap().capture, Some(expected));
            }
        }
    }
}

fn captured(report: &Node115RootReport, index: usize) -> &ReductionNode {
    let Some(CaptureSlot::Value(value)) = report.slots().nth(index).unwrap().capture else {
        panic!("missing slot {index}");
    };
    value
}

fn branch(rows: impl IntoIterator<Item = (u64, ReductionNode)>) -> ReductionNode {
    ReductionNode::Nested(
        rows.into_iter()
            .map(|(index, value)| node115_abci::abci_hash::ReductionRow { index, value })
            .collect(),
    )
}

#[test]
fn funding_error_clocks_keep_independent_niches_and_duration_bits() {
    let mut image = compact_image();
    image[0x4200..0x4208].copy_from_slice(&(-0.0f64).to_le_bytes());
    for first in [false, true] {
        for last in [false, true] {
            image[0x4208..0x4220].fill(0xff);
            if first {
                put_clock(&mut image, 0x4208, 1970, 1, 0, 0);
            } else {
                image[0x4208..0x420c].fill(0);
            }
            if last {
                put_clock(&mut image, 0x4214, 1969, 365, 86_399, 123);
            } else {
                image[0x4214..0x4218].fill(0);
            }
            let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
            let absent = branch([(1, reference_word(0))]);
            let a = if first {
                branch([(0, time_leaf(0, 0)), (1, reference_word(1))])
            } else {
                absent.clone()
            };
            let b = if last {
                branch([(0, time_leaf(-1, 123)), (1, reference_word(1))])
            } else {
                absent
            };
            assert_eq!(
                captured(&report, 11),
                &branch([(0, reference_word(1 << 63)), (1, a), (2, b)])
            );
        }
    }
}

#[test]
fn funding_error_presence_checks_the_whole_date_word_before_clock_conversion() {
    let mut image = compact_image();
    let absent = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
    for shift in 0..32 {
        image[0x4208..0x420c].copy_from_slice(&(1u32 << shift).to_le_bytes());
        let present = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
        assert_ne!(captured(&absent, 11), captured(&present, 11));
    }
}

#[test]
fn initial_usdc_amount_has_a_real_empty_leaf_and_excludes_its_neighbors() {
    // Published BLAKE3 empty-input digest, distinct from eight zero bytes.
    let empty = ReductionNode::Leaf([
        0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc, 0xc9,
        0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca, 0xe4, 0x1f,
        0x32, 0x62,
    ]);
    assert_ne!(empty, reference_word(0));
    for amount in [0u64, 1, 0x1020304050607080, u64::MAX] {
        let mut image = compact_image();
        image[0x4268..0x4270].copy_from_slice(&amount.to_le_bytes());
        for fill in [0, 0xff] {
            image[0x4260..0x4268].fill(fill);
            image[0x4270..0x4278].fill(fill);
            let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
            assert_eq!(
                captured(&report, 47),
                &branch([(0, reference_word(amount)), (1, empty.clone())])
            );
        }
    }
}

#[test]
fn pmi_distinguishes_absence_and_a_zero_address_and_ignores_storage_padding() {
    let mut image = compact_image();
    image[0x42b1..].fill(0xff);
    let absent = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
    assert_eq!(captured(&absent, 54), &branch([(1, reference_word(0))]));
    image[0x42b0] = 1;
    image[0x42b1..0x42c5].fill(0);
    for position in 0..=20 {
        let mut address = [0; 20];
        if position < 20 {
            address[position] = 0x80;
        }
        image[0x42b1..0x42c5].copy_from_slice(&address);
        let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
        assert_eq!(
            captured(&report, 54),
            &branch([
                (0, ReductionNode::Leaf(blake3_hash(&address))),
                (1, reference_word(1))
            ])
        );
        assert_ne!(captured(&report, 54), captured(&absent, 54));
    }
    let present = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
    image[0x42c5..].fill(0);
    assert_eq!(
        present,
        Node115RootReport::from_compact_exchange(&image, 41).unwrap()
    );
    for tag in 0..=u8::MAX {
        image[0x42b0] = tag;
        let observed = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
        assert_eq!(
            captured(&observed, 54),
            captured(if tag == 1 { &present } else { &absent }, 54)
        );
    }
}

#[test]
fn partial_cooldown_uses_the_low_dword_and_preserves_signed_zero() {
    let mut image = compact_image();
    image[0x37e4..0x37f0].fill(0xff);
    let absent = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
    assert_eq!(captured(&absent, 37), &branch([(1, reference_word(0))]));
    for tag in [1u32, 0x101, 0x10001, 0x1000001] {
        image[0x37e0..0x37e4].copy_from_slice(&tag.to_le_bytes());
        for bits in [0u64, 1 << 63] {
            image[0x37e8..0x37f0].copy_from_slice(&bits.to_le_bytes());
            let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
            let expected = if tag == 1 {
                branch([(0, reference_word(bits)), (1, reference_word(1))])
            } else {
                branch([(1, reference_word(0))])
            };
            assert_eq!(captured(&report, 37), &expected);
        }
    }
}

#[test]
fn default_hip3_limits_order_is_not_memory_order() {
    let mut image = guard_image();
    let words = [37u64, 0, 1, 0x1020304050607080, u64::MAX, 1 << 63];
    for (chunk, value) in image[0x41a8..0x41d8].chunks_exact_mut(8).zip(words) {
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    let before = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
    assert_eq!(
        captured(&before, 42),
        &branch([
            (0, reference_word(0)),
            (1, reference_word(1)),
            (2, reference_word(0x1020304050607080)),
            (3, reference_word(u64::MAX)),
            (4, reference_word(37)),
            (5, reference_word(1 << 63))
        ])
    );
    for bit in 0..384 {
        let at = 0x41a8 + bit / 8;
        image[at] ^= 1 << (bit % 8);
        let after = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
        image[at] ^= 1 << (bit % 8);
        let (ReductionNode::Nested(a), ReductionNode::Nested(b)) =
            (captured(&before, 42), captured(&after, 42))
        else {
            panic!("limits branch")
        };
        let changed: Vec<_> = a
            .iter()
            .zip(b)
            .filter_map(|(x, y)| (x != y).then_some(x.index))
            .collect();
        assert_eq!(changed, [[4, 0, 1, 2, 3, 5][bit / 64]]);
        assert_eq!(captured(&before, 43), captured(&after, 43));
    }
}

#[test]
fn hil_modes_keep_a_single_nested_child_before_the_optional_half_life() {
    let mut image = compact_image();
    image[0x3834..0x3838].fill(0xff);
    image[0x3840..0x3848].copy_from_slice(&0.125f64.to_le_bytes());
    image[0x3848..0x3850].copy_from_slice(&u64::MAX.to_le_bytes());
    for tag in [0u32, 1, 0x101] {
        image[0x3830..0x3834].copy_from_slice(&tag.to_le_bytes());
        image[0x3838..0x3840].copy_from_slice(&(-0.0f64).to_le_bytes());
        for mode in 0..=u8::MAX {
            image[0x3850] = mode;
            let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
            let value = u64::from(mode.min(2));
            let mode_branch = branch([(0, ReductionNode::Leaf(blake3_hash(&value.to_le_bytes())))]);
            let half_life = if tag == 1 {
                branch([(0, reference_word(1 << 63)), (1, reference_word(1))])
            } else {
                branch([(1, reference_word(0))])
            };
            let expected = branch([
                (0, mode_branch),
                (1, half_life),
                (2, reference_word(0.125f64.to_bits())),
                (3, reference_word(u64::MAX)),
            ]);
            assert_eq!(captured(&report, 51), &expected);
        }
    }
    let absent = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
    image[0x3838..0x3840].fill(0xff);
    image[0x3851..0x3858].fill(0xff);
    assert_eq!(
        absent,
        Node115RootReport::from_compact_exchange(&image, 41).unwrap()
    );
}

#[test]
fn all_three_gas_auctions_share_the_nested_option_and_six_group_layout() {
    let q = |value| {
        branch([
            (0, reference_word(value)),
            (1, ReductionNode::Leaf(blake3_hash(&[]))),
        ])
    };
    for (index, offset) in [(28, 0x3a00), (29, 0x3a40), (30, 0x3a80)] {
        let mut image = compact_image();
        for (i, word) in [
            0u64,
            1,
            37,
            1 << 63,
            0x1020304050607080,
            u64::MAX,
            0xfedcba9876543210,
        ]
        .into_iter()
        .enumerate()
        {
            let pos = offset + 8 + i * 8;
            image[pos..pos + 8].copy_from_slice(&word.to_le_bytes());
        }
        image[offset + 4..offset + 8].fill(0xff);
        for tag in [0u32, 1, 2, 0x101, 0x102] {
            image[offset..offset + 4].copy_from_slice(&tag.to_le_bytes());
            let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
            let none = branch([(1, reference_word(0))]);
            let end = if tag == 1 {
                branch([(0, q(0)), (1, reference_word(1))])
            } else {
                none.clone()
            };
            let payload = branch([
                (0, branch([(0, reference_word(37)), (1, reference_word(1))])),
                (1, q(0x1020304050607080)),
                (2, end),
                (3, reference_word(u64::MAX)),
                (4, reference_word(1 << 63)),
                (5, q(0xfedcba9876543210)),
            ]);
            let expected = if tag == 2 {
                none
            } else {
                branch([(0, payload), (1, reference_word(1))])
            };
            assert_eq!(captured(&report, index), &expected);
            let mut poisoned = image.clone();
            if tag == 2 {
                poisoned[offset + 4..offset + 64].fill(0x81);
            } else if tag != 1 {
                poisoned[offset + 8..offset + 16].fill(0x81);
            } else {
                poisoned[offset + 4..offset + 8].fill(0x81);
            }
            assert_eq!(
                Node115RootReport::from_compact_exchange(&poisoned, 41).unwrap(),
                report
            );
        }
    }
}

fn set_descriptor(image: &mut [u8], base: usize, root: u64, height: u64, count: u64) {
    for (i, value) in [root, height, count].into_iter().enumerate() {
        let start = base + 8 * i;
        image[start..start + 8].copy_from_slice(&value.to_le_bytes());
    }
}
fn set_node(parent: u64, edge: u16, keys: &[u8], children: &[u64]) -> Vec<u8> {
    let mut b = vec![0x7b; 0xe8 + 8 * children.len()];
    b[..8].copy_from_slice(&parent.to_le_bytes());
    b[0xe4..0xe6].copy_from_slice(&edge.to_le_bytes());
    b[0xe6..0xe8].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    for (i, k) in keys.iter().enumerate() {
        b[8 + i * 20..8 + (i + 1) * 20].fill(*k);
    }
    for (i, k) in children.iter().enumerate() {
        b[0xe8 + i * 8..0xf0 + i * 8].copy_from_slice(&k.to_le_bytes());
    }
    b
}

#[test]
fn empty_address_sets_are_count_only_but_missing_nodes_stay_unknown() {
    let mut image = compact_image();
    for (slot, offset) in [(7, 0x41e8), (44, 0x4250)] {
        set_descriptor(&mut image, offset, 7, u64::MAX, 0);
        let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
        assert_eq!(captured(&report, slot), &branch([(1, reference_word(0))]));
        set_descriptor(&mut image, offset, 7, 0, 1);
        let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
        assert!(report.slots().nth(slot).unwrap().capture.is_none());
    }
    let report = Node115RootReport::from_compact_exchange(&image, 41).unwrap();
    assert!(report.slots().nth(7).unwrap().capture.is_none());
    assert!(report.slots().nth(44).unwrap().capture.is_none());
    assert_eq!(report.missing_slots().count(), 2);
}

#[test]
fn both_address_sets_stream_all_twenty_bytes_in_tree_order() {
    use std::collections::BTreeMap;
    let mut image = compact_image();
    let parent = set_node(0, 0, &[6], &[2, 3]);
    let left = set_node(1, 0, &[1, 2, 3, 4, 5], &[]);
    let right = set_node(1, 1, &[7, 8, 9, 10, 11], &[]);
    let nodes = BTreeMap::from([
        (1, parent.as_slice()),
        (2, left.as_slice()),
        (3, right.as_slice()),
    ]);
    let stream: Vec<u8> = (1u8..=11).flat_map(|key| [key; 20]).collect();
    let expected = branch([
        (0, ReductionNode::Leaf(blake3_hash(&stream))),
        (1, ReductionNode::Leaf(blake3_hash(&11u64.to_le_bytes()))),
    ]);
    for (slot, offset) in [(7, 0x41e8), (44, 0x4250)] {
        set_descriptor(&mut image, offset, 1, 1, 11);
        let report =
            Node115RootReport::from_compact_exchange_with_address_nodes(&image, 41, &nodes)
                .unwrap();
        assert_eq!(captured(&report, slot), &expected);
    }
}

#[test]
fn partial_or_inconsistent_address_trees_never_publish_a_partial_member_digest() {
    use std::collections::BTreeMap;
    let mut image = compact_image();
    let root = set_node(0, 0, &[6], &[2, 3]);
    let left = set_node(1, 0, &[1, 2, 3, 4, 5], &[]);
    let right = set_node(1, 1, &[7, 8, 9, 10, 11], &[]);
    for (height, count) in [(1, 11), (1, 10), (1, 12), (u64::MAX, 11), (1, u64::MAX)] {
        set_descriptor(&mut image, 0x41e8, 1, height, count);
        for issue in 0..8 {
            let mut a = root.clone();
            let mut b = left.clone();
            let mut c = right.clone();
            match issue {
                0 => a[0xe6] = 12,
                1 => a[0xe8] = 1,
                2 => b[0] = 99,
                3 => c[0xe4] = 0,
                4 => c.truncate(0xe7),
                5 => c[8..28].fill(6),
                6 => a[0xf0] = 4,
                _ if (height, count) != (1, 11) => {}
                _ => continue,
            }
            let nodes = BTreeMap::from([(1, a.as_slice()), (2, b.as_slice()), (3, c.as_slice())]);
            let report =
                Node115RootReport::from_compact_exchange_with_address_nodes(&image, 41, &nodes)
                    .unwrap();
            assert!(report.slots().nth(7).unwrap().capture.is_none());
            assert_eq!(captured(&report, 44), &branch([(1, reference_word(0))]));
        }
    }
}

fn map_descriptor(image: &mut [u8], base: usize, capacity: u64, id: u64, head: u64, len: u64) {
    image[base..base + 8].copy_from_slice(&capacity.to_le_bytes());
    set_descriptor(image, base + 8, id, head, len);
}

fn with_buffers(image: &[u8], buffers: &[(u64, &[u8])]) -> Node115RootReport {
    Node115RootReport::from_compact_exchange_with_allocations(
        image,
        41,
        &buffers.iter().copied().collect(),
    )
    .unwrap()
}

fn digest(stream: &[u8]) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(stream))
}

#[test]
fn remaining_amount_map_hashes_ordered_columns_across_the_ring_boundary() {
    let mut image = compact_image();
    let mut buffer = vec![0xff; 32 * 5];
    let amounts = [0u64, 0xfedcba9876543210, u64::MAX, 0x0555555555555555, 42];
    for (i, b) in buffer.chunks_exact_mut(32).enumerate() {
        b[..20].fill(0xa8 - i as u8);
        b[24..].copy_from_slice(&amounts[i].to_le_bytes());
    }
    for head in 0..10 {
        for count in 1..=5 {
            map_descriptor(&mut image, 0x4138, 5, 9, head, count);
            let logical = (head..head + count).map(|i| (i % 5) as usize);
            let address_stream: Vec<_> =
                logical.clone().flat_map(|i| [0xa8 - i as u8; 20]).collect();
            let amount_stream: Vec<_> = logical.flat_map(|i| amounts[i].to_le_bytes()).collect();
            let expected = branch([
                (0, digest(&address_stream)),
                (1, branch([(0, digest(&amount_stream)), (1, digest(&[]))])),
                (2, digest(&count.to_le_bytes())),
            ]);
            let report = with_buffers(&image, &[(9, &buffer)]);
            assert_eq!(captured(&report, 49), &expected);
        }
    }
}

#[test]
fn remaining_amount_map_skips_empty_streams_and_rejects_incomplete_buffers() {
    let mut image = compact_image();
    let base = 0x4138;
    for capacity in [0, 2, 1 << 63] {
        map_descriptor(&mut image, base, capacity, 9, 0, 0);
        let report = with_buffers(&image, &[]);
        assert_eq!(captured(&report, 49), &branch([(2, reference_word(0))]));
    }
    let buffer = [0xa7u8; 64];
    for (capacity, id, head, len) in [
        (1 << 63, 9, 0, 1),
        (0, 9, 0, 1),
        (2, 9, 4, 1),
        (2, 9, 0, 3),
        (2, 0, 0, 2),
        (2, 8, 0, 2),
        (1 << 60, 9, 0, 1),
        (u64::MAX, 9, 0, 1),
    ] {
        map_descriptor(&mut image, base, capacity, id, head, len);
        assert!(
            with_buffers(&image, &[(9, &buffer), (0, &buffer)])
                .slots()
                .nth(49)
                .unwrap()
                .capture
                .is_none()
        );
    }
    map_descriptor(&mut image, base, 2, 9, 1, 2);
    for end in 0..buffer.len() {
        assert!(
            with_buffers(&image, &[(9, &buffer[..end])])
                .slots()
                .nth(49)
                .unwrap()
                .capture
                .is_none()
        );
    }
    assert!(
        Node115RootReport::from_compact_exchange(&image, 41)
            .unwrap()
            .slots()
            .nth(49)
            .unwrap()
            .capture
            .is_none()
    );
}

fn word_stream(words: &[u64]) -> ReductionNode {
    digest(
        &words
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect::<Vec<_>>(),
    )
}

#[test]
fn wrapped_scheduled_cancels_skip_absent_times_but_keep_all_tags_and_counts() {
    let mut image = compact_image();
    let mut buffer = [0xdb; 48 * 3];
    map_descriptor(&mut image, 0x3fa8, 3, 7, 1, 3);
    for (i, item) in buffer.chunks_exact_mut(48).enumerate() {
        item[..20].fill(8 - i as u8);
        item[24..32].copy_from_slice(&[u64::MAX, 0, 19][i].to_le_bytes());
        item[32..36].fill(0);
    }
    for mask in 0u8..8 {
        let mut records = buffer;
        let mut stamps = vec![];
        let mut tags = vec![];
        for (bit, i) in [1, 2, 0].into_iter().enumerate() {
            let present = mask & (1 << bit) != 0;
            tags.push(u64::from(present));
            if present {
                put_clock(
                    &mut records,
                    i * 48 + 32,
                    1969,
                    365,
                    86_397 + i as u32,
                    i as u32,
                );
                stamps.extend_from_slice(&(i as i64 - 3).to_le_bytes());
                stamps.extend_from_slice(&(i as u32).to_le_bytes());
            }
        }
        let report = with_buffers(&image, &[(7, &records)]);
        let mut optional = vec![];
        if mask != 0 {
            optional.push((0, digest(&stamps)));
        }
        optional.push((1, word_stream(&tags)));
        let expected = branch([
            (0, digest(&[[7; 20], [6; 20], [8; 20]].concat())),
            (
                1,
                branch([(0, branch(optional)), (1, word_stream(&[0, 19, u64::MAX]))]),
            ),
            (2, word_stream(&[3])),
        ]);
        assert_eq!(captured(&report, 21), &expected);
    }
}

#[test]
fn user_evm_state_orders_bool_before_time_and_rejects_malformed_flags_locally() {
    let mut image = compact_image();
    for slot in [21, 34] {
        assert_eq!(
            captured(&with_buffers(&image, &[]), slot),
            &branch([(2, reference_word(0))])
        );
    }
    map_descriptor(&mut image, 0x3ff8, 3, 8, 2, 2);
    let mut rows = [0xe7; 56 * 3];
    for (i, flag) in [(0, 1u8), (2, 0)] {
        let value = &mut rows[i * 56..(i + 1) * 56];
        value[..20].fill(0x11 * (flag + 1));
        value[24..32].copy_from_slice(&(12u64 * flag as u64).to_le_bytes());
        value[32..40].copy_from_slice(&(18u64 * flag as u64).to_le_bytes());
        put_clock(value, 40, 1970, 1, 2 * flag as u32, 1_000_000 * flag as u32);
        value[52] = flag;
    }
    let times = [
        0i64.to_le_bytes().as_slice(),
        &0u32.to_le_bytes(),
        &2i64.to_le_bytes(),
        &1_000_000u32.to_le_bytes(),
    ]
    .concat();
    let expected = branch([
        (0, digest(&[[0x11; 20], [0x22; 20]].concat())),
        (
            1,
            branch([
                (0, word_stream(&[0, 12])),
                (1, word_stream(&[0, 18])),
                (2, digest(&[0, 1])),
                (3, digest(&times)),
            ]),
        ),
        (2, word_stream(&[2])),
    ]);
    let valid = with_buffers(&image, &[(8, &rows)]);
    assert_eq!(captured(&valid, 34), &expected);
    for b in [2, 255] {
        rows[52] = b;
        let rejected = with_buffers(&image, &[(8, &rows)]);
        assert!(rejected.slots().nth(34).unwrap().capture.is_none());
        assert_eq!(captured(&rejected, 21), captured(&valid, 21));
    }
    map_descriptor(&mut image, 0x3fa8, 3, 9, 0, 1);
    for slot in [21, 34] {
        assert!(
            with_buffers(&image, &[])
                .slots()
                .nth(slot)
                .unwrap()
                .capture
                .is_none()
        );
    }
}

#[test]
fn two_visited_rows_with_one_address_do_not_materialize_a_map() {
    let mut image = compact_image();
    for (slot, base, stride) in [
        (19, 0x3f88, 48),
        (21, 0x3fa8, 48),
        (34, 0x3ff8, 56),
        (40, 0x40a0, 41),
        (49, 0x4138, 32),
    ] {
        map_descriptor(&mut image, base, 3, 9, 2, 2);
        let mut rows = vec![0u8; stride * 3];
        rows[24] = 12;
        assert!(
            with_buffers(&image, &[(9, &rows)])
                .slots()
                .nth(slot)
                .unwrap()
                .capture
                .is_none()
        );
        rows[19] = 1;
        assert!(
            with_buffers(&image, &[(9, &rows)])
                .slots()
                .nth(slot)
                .unwrap()
                .capture
                .is_some()
        );
    }
}

#[test]
fn names_hash_stored_utf8_byte_lengths_and_ignore_unvisited_data() {
    let mut image = compact_image();
    assert_eq!(
        captured(&with_buffers(&image, &[]), 19),
        &branch([(2, reference_word(0))])
    );
    map_descriptor(&mut image, 0x3f88, 4, 5, 3, 3);
    let mut ring = [0xb6; 48 * 4];
    let label = "é中".as_bytes();
    for (i, k, id, len) in [(3, 7, 13u64, 5u64), (0, 2, 0, 0), (1, 4, 14, 2)] {
        let item = &mut ring[i * 48..(i + 1) * 48];
        item[..20].fill(k);
        item[24..32].copy_from_slice(&len.to_le_bytes());
        item[32..40].copy_from_slice(&id.to_le_bytes());
        item[40..48].copy_from_slice(&len.to_le_bytes());
    }
    let expected = branch([
        (0, digest(&[[7; 20], [2; 20], [4; 20]].concat())),
        (
            1,
            digest(
                &[
                    5u64.to_le_bytes().as_slice(),
                    label,
                    &0u64.to_le_bytes(),
                    &2u64.to_le_bytes(),
                    b"ab",
                ]
                .concat(),
            ),
        ),
        (2, word_stream(&[3])),
    ]);
    let report = with_buffers(&image, &[(5, &ring), (13, label), (14, b"ab\xff")]);
    assert_eq!(captured(&report, 19), &expected);
    for bad in [b"".as_slice(), &label[..4], &[0xff; 5]] {
        let skipped = with_buffers(&image, &[(5, &ring), (13, bad), (14, b"ab")]);
        assert!(skipped.slots().nth(19).unwrap().capture.is_none());
    }
    assert!(
        with_buffers(&image, &[(5, &ring), (13, label)])
            .slots()
            .nth(19)
            .unwrap()
            .capture
            .is_none()
    );
    ring[3 * 48 + 32..3 * 48 + 40].fill(0);
    assert!(
        with_buffers(&image, &[(5, &ring), (0, label), (14, b"ab")])
            .slots()
            .nth(19)
            .unwrap()
            .capture
            .is_none()
    );
}

#[test]
fn wrapped_staking_links_keep_tag_positions_and_only_visited_payload_streams() {
    let mut image = compact_image();
    assert_eq!(
        captured(&with_buffers(&image, &[]), 40),
        &branch([(0, branch([(2, reference_word(0))]))])
    );
    map_descriptor(&mut image, 0x40a0, 3, 19, 2, 3);
    let mut ring = [0; 41 * 3];
    for code in 0..27 {
        let mut payloads = [vec![], vec![], vec![]];
        let mut tags = vec![];
        let mut n = code;
        for (i, key) in [(2, 9u8), (0, 6), (1, 8)] {
            let tag = n % 3;
            n /= 3;
            let item = &mut ring[i * 41..(i + 1) * 41];
            item[..20].fill(key);
            item[20] = tag as u8;
            item[21..].fill(10 + key);
            payloads[tag].extend_from_slice(&[10 + key; 20]);
            tags.push(tag as u64);
        }
        let mut expected = vec![];
        for (i, bytes) in payloads.iter().enumerate() {
            if !bytes.is_empty() {
                expected.push((i as u64, digest(bytes)));
            }
        }
        expected.push((3, word_stream(&tags)));
        let map = branch([
            (0, digest(&[[9; 20], [6; 20], [8; 20]].concat())),
            (1, branch(expected)),
            (2, word_stream(&[3])),
        ]);
        assert_eq!(
            captured(&with_buffers(&image, &[(19, &ring)]), 40),
            &branch([(0, map)])
        );
    }
    for bad in [3, 255] {
        ring[41 + 20] = bad;
        assert!(
            with_buffers(&image, &[(19, &ring)])
                .slots()
                .nth(40)
                .unwrap()
                .capture
                .is_none()
        );
    }
}

#[test]
fn all_five_map_iterators_visit_left_separator_right_in_the_same_order_as_ring_rows() {
    // slot, field, row bytes, tree parent, keys, values, edge tag, child array
    for (slot, base, stride, parent, keys, values, tag, children) in [
        (49, 0x4138, 32, 0, 0x60, 8, 0x13c, 0x140),
        (19, 0x3f88, 48, 0, 0x110, 8, 0x1ec, 0x1f0),
        (21, 0x3fa8, 48, 0, 0x110, 8, 0x1ec, 0x1f0),
        (34, 0x3ff8, 56, 0x160, 0x168, 0, 0x244, 0x248),
        (40, 0x40a0, 41, 0, 8, 0xe8, 0xe4, 0x1d0),
    ] {
        let mut image = compact_image();
        let mut ring = vec![0u8; stride * 11];
        let mut names = Vec::new();
        for (i, record) in ring.chunks_exact_mut(stride).enumerate() {
            let u = i as u64;
            record[..20].fill(i as u8 + 1);
            match slot {
                49 => record[24..32].copy_from_slice(&(u + 42).to_le_bytes()),
                19 => {
                    record[24..32].copy_from_slice(&1u64.to_le_bytes());
                    record[32..40].copy_from_slice(&(100 + u).to_le_bytes());
                    record[40..48].copy_from_slice(&1u64.to_le_bytes());
                    names.push((100 + u, [b'A' + i as u8]));
                }
                21 => {
                    record[24..32].copy_from_slice(&(u + 14).to_le_bytes());
                    if i % 2 == 0 {
                        put_clock(record, 32, 1970, 1, i as u32, 0);
                    }
                }
                34 => {
                    record[24..32].copy_from_slice(&(u + 67).to_le_bytes());
                    record[32..40].copy_from_slice(&(u + 21).to_le_bytes());
                    put_clock(record, 40, 1970, 1, i as u32, 73);
                    record[52] = (i % 2) as u8;
                }
                40 => {
                    record[20] = (i % 3) as u8;
                    record[21..41].fill(i as u8 + 20);
                }
                _ => unreachable!(),
            }
        }
        let offset = if slot == 40 { 20 } else { 24 };
        let width = stride - offset;
        let make_node = |first: usize, len: usize, child: Option<u16>| {
            let mut node = vec![0x7d; children + if child.is_none() { 16 } else { 0 }];
            node[parent..parent + 8].copy_from_slice(&u64::from(child.is_some()).to_le_bytes());
            if let Some(edge) = child {
                node[tag..tag + 2].copy_from_slice(&edge.to_le_bytes());
            } else {
                node[children..children + 8].copy_from_slice(&2u64.to_le_bytes());
                node[children + 8..].copy_from_slice(&3u64.to_le_bytes());
            }
            node[tag + 2..tag + 4].copy_from_slice(&(len as u16).to_le_bytes());
            for i in 0..len {
                let entry = &ring[(first + i) * stride..(first + i + 1) * stride];
                node[keys + i * 20..keys + (i + 1) * 20].copy_from_slice(&entry[..20]);
                node[values + i * width..values + (i + 1) * width]
                    .copy_from_slice(&entry[offset..]);
            }
            node
        };
        let root = make_node(5, 1, None);
        let left = make_node(0, 5, Some(0));
        let right = make_node(6, 5, Some(1));
        let read = |image: &[u8], root: &[u8], right: &[u8]| {
            let mut inputs = vec![
                (1, root),
                (2, left.as_slice()),
                (3, right),
                (4, ring.as_slice()),
            ];
            inputs.extend(names.iter().map(|(key, bytes)| (*key, bytes.as_slice())));
            with_buffers(image, &inputs)
        };
        map_descriptor(&mut image, base, 11, 4, 0, 11);
        let expected = read(&image, &root, &right);
        captured(&expected, slot);
        map_descriptor(&mut image, base, 1 << 63, 1, 1, 11);
        assert_eq!(read(&image, &root, &right), expected, "slot {slot}");
        assert!(
            with_buffers(&image, &[])
                .slots()
                .nth(slot)
                .unwrap()
                .capture
                .is_none()
        );

        // Failing on the last subtree must discard the earlier streams.
        let missing = |report: Node115RootReport| {
            assert!(report.slots().nth(slot).unwrap().capture.is_none())
        };
        missing(read(&image, &root, &right[..children - 1]));
        missing(read(&image, &root[..children + 15], &right));
        for at in [tag, parent, tag + 2, keys] {
            let mut bad = right.clone();
            bad[at] = 0;
            if at == keys {
                bad[keys..keys + 20].copy_from_slice(&left[keys..keys + 20]);
            }
            missing(read(&image, &root, &bad));
        }
        for pointer in [0u64, 1, 2, 90] {
            let mut bad = root.clone();
            bad[children + 8..].copy_from_slice(&pointer.to_le_bytes());
            missing(read(&image, &bad, &right));
        }
        for (height, count) in [(1, 10), (1, 12), (u64::MAX, 11), (1, u64::MAX)] {
            map_descriptor(&mut image, base, 1 << 63, 1, height, count);
            missing(read(&image, &root, &right));
        }
    }
}

// Independently materialize the cases of RE-009-node115-hash-signature-tracker-root.
// The populated height, address and time rings each wrap.
fn signature_inputs(image: &mut [u8], base: usize) -> Vec<Vec<u8>> {
    let put = |dst: &mut [u8], at: usize, x: u64| dst[at..at + 8].copy_from_slice(&x.to_le_bytes());
    fn pattern(out: &mut [u8], seed: usize) {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (31 * seed + 7 * i) as u8;
        }
    }
    fn signature(out: &mut [u8], key_width: usize, seed: usize) {
        pattern(&mut out[..key_width], seed);
        let offset = if key_width == 32 { 32 } else { 24 };
        pattern(&mut out[offset..offset + 32], seed + 1);
        pattern(&mut out[offset + 32..offset + 64], seed + 2);
        out[offset + 64] = 27 + ((seed + 1) & 1) as u8;
    }
    let b = &mut image[base..base + 0xb8];
    let name = b"tracker-fixture".to_vec();
    set_descriptor(b, 0, name.len() as u64, 1, name.len() as u64);
    map_descriptor(b, 0x18, 2, 2, 1, 2);
    put(b, 0x38, 1.5f64.to_bits());
    put(b, 0x40, (-2.25f64).to_bits());
    set_descriptor(b, 0x48, 2, 6, 2);
    map_descriptor(b, 0x60, 2, 9, 1, 2);
    put(b, 0x80, 95);
    put(b, 0x88, 0.5f64.to_bits());
    b[0x90..0x92].fill(1);
    pattern(&mut b[0x92..0xb2], 15);
    let mut heights = vec![0; 160];
    put(&mut heights, 0, 101);
    heights[40] = 1;
    heights[41..73].fill(0xb6);
    put(&mut heights, 80, 100);
    map_descriptor(&mut heights, 88, 1, 3, 0, 1);
    pattern(&mut heights[121..153], 1);
    let mut votes = vec![0; 96];
    pattern(&mut votes[..32], 2);
    map_descriptor(&mut votes, 32, 1, 4, 0, 1);
    map_descriptor(&mut votes, 64, 2, 5, 1, 2);
    let mut keyed = vec![0xbc; 104];
    signature(&mut keyed, 32, 3);
    let mut addresses = vec![0xcd; 192];
    signature(&mut addresses[96..], 20, 5);
    signature(&mut addresses[..96], 20, 7);
    let mut quorum = vec![0; 208];
    put(&mut quorum, 0, 90);
    pattern(&mut quorum[72..104], 9);
    map_descriptor(&mut quorum, 8, 1, 7, 0, 1);
    put(&mut quorum, 104, 95);
    pattern(&mut quorum[176..208], 12);
    map_descriptor(&mut quorum, 144, 1, 8, 0, 1);
    let mut first = vec![0xde; 96];
    let mut second = vec![0xef; 96];
    signature(&mut first, 20, 10);
    signature(&mut second, 20, 13);
    let mut times = vec![0xa1; 48];
    put(&mut times, 0, 101);
    put_clock(&mut times, 8, 1970, 1, 0, 0);
    put(&mut times, 24, 100);
    put_clock(&mut times, 32, 2024, 61, 43_205, 250_000_000);
    vec![
        name, heights, votes, keyed, addresses, quorum, first, second, times,
    ]
}

fn tracker_report(image: &[u8], allocations: &[Vec<u8>]) -> Node115RootReport {
    let refs: Vec<_> = allocations
        .iter()
        .enumerate()
        .map(|(i, bytes)| (1 + i as u64, bytes.as_slice()))
        .collect();
    with_buffers(image, &refs)
}

#[test]
fn both_compact_signature_trackers_match_the_independent_raw_oracle() {
    use node115_abci::abci_hash::{compute_reduction_node_root, encode_reduction_node};
    let oracle = include_str!(
        "../../../research/work-items/RE-009-node115-hash-signature-tracker-root/oracle.tsv"
    );
    for (slot, base) in [(56, 0x3d98), (57, 0x3e50)] {
        for case in ["empty", "populated", "populated_h_absent"] {
            let mut image = compact_image();
            let buffers = if case == "empty" {
                Vec::new()
            } else {
                signature_inputs(&mut image, base)
            };
            if case == "populated_h_absent" {
                image[base + 0x90..base + 0x92].fill(0);
            }
            let report = tracker_report(&image, &buffers);
            let subtree = captured(&report, slot);
            let row = oracle
                .lines()
                .find(|l| l.starts_with(&format!("tree\t{case}\t")))
                .unwrap();
            let fields: Vec<_> = row.split('\t').collect();
            let hex = |raw: &[u8]| raw.iter().map(|b| format!("{b:02x}")).collect::<String>();
            assert_eq!(
                hex(&encode_reduction_node(subtree).unwrap()),
                fields[2],
                "{case}"
            );
            assert_eq!(
                hex(&compute_reduction_node_root(subtree).unwrap()),
                fields[3],
                "{case}"
            );
        }
    }
}

#[test]
fn signature_tracker_rejects_a_partial_corrupt_or_aliased_allocation() {
    let mut image = compact_image();
    let base = 0x3d98;
    let buffers = signature_inputs(&mut image, base);
    let good = tracker_report(&image, &buffers);
    let check_missing = |report: Node115RootReport| {
        assert!(report.slots().nth(56).unwrap().capture.is_none());
        assert_eq!(captured(&report, 57), captured(&good, 57));
    };
    for i in 0..buffers.len() {
        let mut bad = buffers.clone();
        bad[i].pop();
        check_missing(tracker_report(&image, &bad));
        bad[i].clear();
        check_missing(tracker_report(&image, &bad));
    }
    for i in [0, 1, 2, 4] {
        let mut bad = buffers.clone();
        match i {
            0 => bad[0][0] = 0xff,
            1 => bad[1][40] = 2,
            2 => map_descriptor(&mut bad[2], 64, 1, 4, 0, 1),
            4 => bad[4].copy_within(0..20, 96),
            _ => unreachable!(),
        }
        check_missing(tracker_report(&image, &bad));
    }
    for (cap, head, count) in [(1 << 63, 0, 2), (2, 5, 2), (2, 0, 3), (u64::MAX, 0, 1)] {
        let mut bad = image.clone();
        map_descriptor(&mut bad, base + 24, cap, 2, head, count);
        check_missing(tracker_report(&bad, &buffers));
    }
    image[base + 0x91] = 2;
    check_missing(tracker_report(&image, &buffers));
}

fn tracker_leaf(
    raw: &mut Vec<u8>,
    stride: usize,
    head: usize,
    count_at: usize,
    size: usize,
    columns: [(usize, usize, usize); 2],
) {
    let n = raw.len() / stride;
    let mut node = vec![0; size];
    node[count_at..count_at + 2].copy_from_slice(&(n as u16).to_le_bytes());
    for i in 0..n {
        let r = &raw[((i + head) % n) * stride..];
        for (src, start, width) in columns {
            let dst = start + i * width;
            node[dst..dst + width].copy_from_slice(&r[src..src + width]);
        }
    }
    *raw = node;
}

// Repack the preserved ring oracle into the distinct #115 leaf columns,
// from the innermost map outwards. Addresses also appear in two quorum
// records, with ownership independent of the vote's address collection.
fn signature_trees(image: &mut [u8], base: usize, mask: u8) -> Vec<Vec<u8>> {
    let mut b = signature_inputs(image, base);
    let tag = 1 << 63;
    if mask & 1 != 0 {
        tracker_leaf(
            &mut b[3],
            104,
            0,
            0x482,
            0x488,
            [(0, 0, 32), (32, 0x168, 72)],
        );
        map_descriptor(&mut b[2], 32, tag, 4, 0, 1);
    }
    for (flag, id, holder, offset, head, count) in [
        (2, 5, 2, 64, 1, 2),
        (4, 7, 5, 8, 0, 1),
        (8, 8, 5, 144, 0, 1),
    ] {
        if mask & flag != 0 {
            tracker_leaf(
                &mut b[id - 1],
                96,
                head,
                0x3fe,
                0x400,
                [(0, 0x320, 20), (24, 8, 72)],
            );
            map_descriptor(&mut b[holder], offset, tag, id as u64, 0, count);
        }
    }
    if mask & 16 != 0 {
        tracker_leaf(
            &mut b[2],
            96,
            0,
            0x42a,
            0x430,
            [(0, 0x2c0, 32), (32, 0, 64)],
        );
        map_descriptor(&mut b[1], 88, tag, 3, 0, 1);
    }
    if mask & 32 != 0 {
        tracker_leaf(&mut b[1], 80, 1, 0x37a, 0x380, [(0, 8, 8), (8, 0x60, 72)]);
        map_descriptor(image, base + 24, tag, 2, 0, 2);
    }
    if mask & 64 != 0 {
        tracker_leaf(&mut b[8], 24, 1, 0xe6, 0xe8, [(0, 8, 8), (8, 0x60, 12)]);
        map_descriptor(image, base + 96, tag, 9, 0, 2);
    }
    b
}

#[test]
fn signature_tracker_tree_and_ring_mixtures_reproduce_the_oracle_inputs() {
    for (slot, base) in [(56, 0x3d98), (57, 0x3e50)] {
        let mut image = compact_image();
        let source = signature_inputs(&mut image, base);
        let expected = tracker_report(&image, &source);
        let digest = expected.compute_state_root().unwrap();
        for mask in 1..128 {
            let inputs = signature_trees(&mut image, base, mask);
            let report = tracker_report(&image, &inputs);
            assert_eq!(
                captured(&report, slot),
                captured(&expected, slot),
                "slot {slot}, mask {mask}"
            );
            assert_eq!(report.compute_state_root().unwrap(), digest);
        }
    }
}

#[test]
fn signature_tracker_tree_rejects_corrupt_columns_and_cross_collection_reuse() {
    let mut image = compact_image();
    let b = signature_trees(&mut image, 0x3d98, 127);
    let reference = tracker_report(&image, &b);
    assert!(reference.compute_state_root().is_ok());
    let check = |bad: &[Vec<u8>]| {
        let report = tracker_report(&image, bad);
        assert!(report.slots().nth(56).unwrap().capture.is_none());
        assert_eq!(captured(&report, 57), captured(&reference, 57));
        assert!(report.compute_state_root().is_err());
    };
    for i in [1, 2, 3, 4, 6, 7, 8] {
        let mut bad = b.clone();
        bad[i].pop();
        check(&bad);
    }
    let mut bad = b.clone();
    bad[1].copy_within(8..16, 16);
    check(&bad);
    let mut bad = b.clone();
    bad[4].copy_within(0x320..0x334, 0x334);
    check(&bad);
    let mut bad = b.clone();
    bad[8].copy_within(8..16, 16);
    check(&bad);
    let mut bad = b.clone();
    map_descriptor(&mut bad[5], 144, 1 << 63, 7, 0, 1);
    check(&bad);
    let mut bad = b.clone();
    bad[1][0x60 + 32] = 2;
    check(&bad);
}

mod vtg_fixture {
    use super::*;
    use node115_abci::abci_hash::{compute_reduction_node_root, encode_reduction_node};

    const ARMS: &str =
        include_str!("../../../research/work-items/RE-009-node115-vtg-p-variants/arms.tsv");
    const VARIANTS: &str =
        include_str!("../../../research/work-items/RE-009-node115-vtg-p-variants/oracle.tsv");
    const RECORDS: &str =
        include_str!("../../../research/work-items/RE-009-node115-vtg-record-root/oracle.tsv");
    const BASE: usize = 0x3d40;
    fn unhex(s: &str) -> Vec<u8> {
        if s == "_" || s == "-" {
            return vec![];
        }
        s.as_bytes()
            .chunks_exact(2)
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }
    fn check(node: &ReductionNode, columns: &[&str]) {
        assert_eq!(encode_reduction_node(node).unwrap(), unhex(columns[0]));
        assert_eq!(
            compute_reduction_node_root(node).unwrap().as_slice(),
            unhex(columns[1])
        );
    }
    fn named(b: &mut [u8], offset: usize, value: &[u8]) {
        b[offset..offset + value.len()].copy_from_slice(value);
    }
    struct Inputs {
        tree: bool,
        parts: Vec<Vec<u8>>,
    }

    fn string(b: &mut [u8], text: &str, inputs: &mut Inputs) {
        let bytes = unhex(text);
        let n = bytes.len() as u64;
        inputs.parts.push(bytes);
        set_descriptor(b, 0, n, inputs.parts.len() as u64, n);
    }
    // Materialize the logical rows in a physical buffer, with the last
    // row wrapped back to zero and an unvisited poisoned row when empty.
    fn ring(b: &mut [u8], mut rows: Vec<u8>, width: usize, inputs: &mut Inputs) {
        if inputs.tree {
            return tree(b, &rows, width, inputs);
        }
        let count = rows.len() / width;
        let head = u64::from(count > 1);
        if count > 1 {
            rows.rotate_right(width);
        }
        if count == 0 {
            rows.resize(width, 0xfd);
        }
        inputs.parts.push(rows);
        map_descriptor(
            b,
            0,
            count.max(1) as u64,
            inputs.parts.len() as u64,
            head,
            count as u64,
        );
    }

    fn put_field(b: &mut [u8], kind: &str, text: &str, inputs: &mut Inputs) {
        match kind {
            "string" => string(b, text, inputs),
            "opt_string" => {
                if text == "-" {
                    named(b, 0, &(1u64 << 63).to_le_bytes())
                } else {
                    string(b, text.strip_prefix('+').unwrap(), inputs);
                }
            }
            "opt_raw4" | "opt_u64" => {
                let tag = u32::from(text != "-");
                named(b, 0, &tag.to_le_bytes());
                if let Some(hex) = text.strip_prefix('+') {
                    named(b, if kind == "opt_raw4" { 4 } else { 8 }, &unhex(hex));
                }
            }
            "opt_raw8" | "opt_u8" => {
                if text == "-" {
                    b.fill(if kind == "opt_raw8" { 0 } else { 2 });
                } else {
                    named(b, 0, &unhex(text.strip_prefix('+').unwrap()));
                }
            }
            "map_str_str" | "map_str_optstr" => {
                let mut data = vec![];
                for pair in text
                    .strip_prefix('m')
                    .unwrap()
                    .split('.')
                    .filter(|s| !s.is_empty())
                {
                    let (k, v) = pair.split_once('=').unwrap();
                    let mut row = [0xbd; 48];
                    string(&mut row, k, inputs);
                    put_field(
                        &mut row[24..],
                        if kind == "map_str_str" {
                            "string"
                        } else {
                            "opt_string"
                        },
                        v,
                        inputs,
                    );
                    data.extend_from_slice(&row);
                }
                ring(b, data, 48, inputs);
            }
            _ => named(b, 0, &unhex(text)),
        }
    }

    // The tests read the actual static arm table, independently of the
    // decoder's variant match, and poison all non-field bytes.
    fn candidate(b: &mut [u8], spec: &str, inputs: &mut Inputs) {
        if spec == "-" {
            named(b, 0, &0x86u32.to_le_bytes());
            return;
        }
        let (tag, args) = spec.split_once(':').unwrap();
        let index = usize::from_str_radix(tag, 16).unwrap();
        named(b, 0, &(0x14 + index as u64).to_le_bytes());
        let fields = ARMS
            .lines()
            .nth(index + 1)
            .unwrap()
            .split('\t')
            .nth(5)
            .unwrap();
        if fields == "-" {
            assert!(args.is_empty());
            return;
        }
        assert_eq!(fields.split_whitespace().count(), args.split(',').count());
        for (f, val) in fields.split_whitespace().zip(args.split(',')) {
            let (_, layout) = f.split_once("@+0x").unwrap();
            let pieces: Vec<_> = layout.split(':').collect();
            let start = usize::from_str_radix(pieces[0], 16).unwrap();
            let width = usize::from_str_radix(&pieces[3][2..], 16).unwrap();
            put_field(&mut b[start..start + width], pieces[2], val, inputs);
        }
    }
    fn key_set(b: &mut [u8], n: &str, width: usize, seed: usize, inputs: &mut Inputs) {
        let bytes = (0..n.parse().unwrap())
            .flat_map(|i| (0..width).map(move |j| ((seed + i) * 29 + j * 13 + 1) as u8))
            .collect();
        ring(b, bytes, width, inputs);
    }
    fn materialize(name: &str, spec: &str) -> Node115RootReport {
        materialize_form(name, spec, false)
    }
    fn materialize_form(name: &str, spec: &str, tree: bool) -> Node115RootReport {
        let mut image = compact_image();
        let mut inputs = Inputs {
            tree,
            parts: vec![],
        };
        string(&mut image[BASE..], name, &mut inputs);
        let mut records = vec![];
        for (r, text) in spec.split('|').filter(|s| !s.is_empty()).enumerate() {
            let (option, pairs) = text.split_once('/').unwrap();
            let mut record = [0xba; 0x110];
            candidate(&mut record, option, &mut inputs);
            let mut entries = vec![];
            for (e, pair) in pairs.split('&').filter(|s| !s.is_empty()).enumerate() {
                let (p, sizes) = pair.split_once('@').unwrap();
                let (a, b) = sizes.split_once('.').unwrap();
                let mut entry = [0xbc; 0x130];
                candidate(&mut entry, p, &mut inputs);
                let seed = r * 16 + e * 4;
                key_set(&mut entry[0xf0..], a, 32, seed, &mut inputs);
                key_set(&mut entry[0x110..], b, 20, 100 + seed, &mut inputs);
                entries.extend_from_slice(&entry);
            }
            ring(&mut record[0xf0..], entries, 0x130, &mut inputs);
            records.extend_from_slice(&record);
        }
        ring(&mut image[BASE + 24..], records, 0x110, &mut inputs);
        tracker_report(&image, &inputs.parts)
    }

    // Project the logical test rows before any ring rotation. The 35-record
    // oracle requires three 11-item leaves and two separators at the root.
    fn tree(b: &mut [u8], rows: &[u8], width: usize, inputs: &mut Inputs) {
        let n = rows.len() / width;
        if n == 0 {
            map_descriptor(b, 0, 1 << 63, 0, 0, 0);
            return;
        }
        let id = 1 + inputs.parts.len() as u64;
        let (key, key_width, value, value_width, count, edges) = match width {
            272 => (0xbbc, 0, 0, 272, 0xbba, 0xbc0),
            304 => (0x2c0, 240, 0, 64, 0xd1a, 0xd20),
            32 => (0, 32, 0x16c, 0, 0x16a, 0x170),
            20 => (8, 20, 0xe8, 0, 0xe6, 0xe8),
            48 => (8, 24, 0x110, 24, 0x21a, 0x220),
            _ => panic!("unrecognised VTG width"),
        };
        let node = |indices: &[usize]| {
            assert!((1..=11).contains(&indices.len()));
            let mut data = vec![0; edges];
            data[count..count + 2].copy_from_slice(&(indices.len() as u16).to_le_bytes());
            for (i, j) in indices.iter().enumerate() {
                let row = &rows[*j * width..(*j + 1) * width];
                let k = key + key_width * i;
                let v = value + value_width * i;
                data[k..k + key_width].copy_from_slice(&row[..key_width]);
                data[v..v + value_width].copy_from_slice(&row[key_width..]);
            }
            data
        };
        if n == 35 {
            assert_eq!(width, 272);
            let mut top = node(&[11, 23]);
            for child in [id + 1, id + 2, id + 3] {
                top.extend(child.to_le_bytes());
            }
            inputs.parts.push(top);
            for j in 0..3 {
                let mut leaf = node(&(12 * j..12 * j + 11).collect::<Vec<_>>());
                named(&mut leaf, 0xbb0, &id.to_le_bytes());
                named(&mut leaf, 0xbb8, &(j as u16).to_le_bytes());
                inputs.parts.push(leaf);
            }
        } else {
            inputs.parts.push(node(&(0..n).collect::<Vec<_>>()));
        }
        map_descriptor(b, 0, 1 << 63, id, u64::from(n == 35), n as u64);
    }

    #[test]
    fn vtg_tree_cases_preserve_all_record_and_candidate_oracles() {
        let mut slots = 0;
        for line in RECORDS.lines().filter(|l| l.starts_with("slot32\t")) {
            let row: Vec<_> = line.split('\t').collect();
            let spec = vec!["-/"; row[2].parse().unwrap()].join("|");
            check(
                captured(&materialize_form(row[1], &spec, true), 32),
                &row[3..],
            );
            slots += 1;
        }
        let mut cases = 0;
        for line in VARIANTS.lines() {
            let row: Vec<_> = line.split('\t').collect();
            match row[0] {
                "slot32" => {
                    check(
                        captured(&materialize_form(row[1], row[2], true), 32),
                        &row[3..],
                    );
                    slots += 1;
                }
                "p" => {
                    let spec = row[1]
                        .split(';')
                        .map(|s| format!("{s}/"))
                        .collect::<Vec<_>>()
                        .join("|");
                    let report = materialize_form("-", &spec, true);
                    let mut node = captured(&report, 32);
                    for idx in [2, 1, 0, 0] {
                        let ReductionNode::Nested(children) = node else {
                            panic!("missing VTG branch")
                        };
                        node = &children.iter().find(|c| c.index == idx).unwrap().value;
                    }
                    check(node, &row[2..]);
                    cases += 1;
                }
                _ => {}
            }
        }
        assert_eq!((slots, cases), (22, 119));
    }

    #[test]
    fn complete_vtg_subtrees_match_both_preserved_oracles() {
        let mut checked = 0;
        for line in RECORDS.lines().filter(|l| l.starts_with("slot32\t")) {
            let row: Vec<_> = line.split('\t').collect();
            let spec = vec!["-/"; row[2].parse().unwrap()].join("|");
            check(captured(&materialize(row[1], &spec), 32), &row[3..]);
            checked += 1;
        }
        for line in VARIANTS.lines().filter(|l| l.starts_with("slot32\t")) {
            let row: Vec<_> = line.split('\t').collect();
            check(captured(&materialize(row[1], row[2]), 32), &row[3..]);
            checked += 1;
        }
        assert_eq!(checked, 22);
    }

    #[test]
    fn materialized_candidate_streams_match_all_119_preserved_p_cases() {
        let mut checked = 0;
        for line in VARIANTS.lines().filter(|l| l.starts_with("p\t")) {
            let row: Vec<_> = line.split('\t').collect();
            let records = row[1]
                .split(';')
                .map(|s| format!("{s}/"))
                .collect::<Vec<_>>()
                .join("|");
            let report = materialize("-", &records);
            let mut node = captured(&report, 32);
            for idx in [2, 1, 0, 0] {
                let ReductionNode::Nested(children) = node else {
                    panic!("missing P branch")
                };
                node = &children.iter().find(|c| c.index == idx).unwrap().value;
            }
            check(node, &row[2..]);
            checked += 1;
        }
        assert_eq!(checked, 119);
    }

    #[test]
    fn action_child_twenty_matches_all_119_preserved_p_cases() {
        let mut checked = 0;
        for line in VARIANTS.lines().filter(|l| l.starts_with("p\t")) {
            let row: Vec<_> = line.split('\t').collect();
            let mut inputs = Inputs {
                tree: false,
                parts: vec![],
            };
            let mut rows = vec![];
            for spec in row[1].split(';') {
                let mut b = [0; 328];
                candidate(&mut b[16..256], spec, &mut inputs);
                rows.extend_from_slice(&b);
            }
            let n = (rows.len() / 328) as u64;
            inputs.parts.push(rows);
            let mut schedule = vec![0; 40];
            set_descriptor(&mut schedule, 16, n, inputs.parts.len() as u64, n);
            inputs.parts.push(schedule);
            let mut image = compact_image();
            map_descriptor(&mut image, 0x40c0, 1, inputs.parts.len() as u64, 0, 1);
            let report = tracker_report(&image, &inputs.parts);
            let mut node = captured(&report, 41);
            for idx in [0, 1, 0, 1, 20] {
                let ReductionNode::Nested(children) = node else {
                    panic!("missing delayed P branch")
                };
                node = &children.iter().find(|c| c.index == idx).unwrap().value;
            }
            check(node, &row[2..]);
            checked += 1;
        }
        assert_eq!(checked, 119);
    }

    #[test]
    fn low_word_vtg_variants_and_invalid_outer_inputs_are_distinguished() {
        let mut image = compact_image();
        map_descriptor(&mut image, BASE + 24, 1, 7, 0, 1);
        let mut record = vec![0; 0x110];
        // The later oracle packets supply positive cases for every
        // historical gap, including the below-0x14 alternative.
        assert_eq!(
            ARMS.lines()
                .skip(1)
                .filter(|line| line.contains(":unmapped:"))
                .count(),
            34
        );
        for tag in 0u64..0x14 {
            named(&mut record, 0, &tag.to_le_bytes());
            assert!(
                with_buffers(&image, &[(7, &record)])
                    .slots()
                    .nth(32)
                    .unwrap()
                    .capture
                    .is_some(),
                "word {tag:#x}"
            );
        }
        for tag in [0x61u64, 0x87, u64::MAX] {
            named(&mut record, 0, &tag.to_le_bytes());
            assert!(
                with_buffers(&image, &[(7, &record)])
                    .slots()
                    .nth(32)
                    .unwrap()
                    .capture
                    .is_none()
            );
        }
        named(&mut record, 0, &0x86u64.to_le_bytes());
        assert!(
            with_buffers(&image, &[(7, &record[..0x10f])])
                .slots()
                .nth(32)
                .unwrap()
                .capture
                .is_none()
        );
        map_descriptor(&mut record, 0xf0, 1, 8, 0, 1);
        assert!(
            with_buffers(&image, &[(7, &record)])
                .slots()
                .nth(32)
                .unwrap()
                .capture
                .is_none()
        );
    }
}

fn quantity_stream(words: &[u64]) -> ReductionNode {
    branch([(0, word_stream(words)), (1, digest(&[]))])
}

#[test]
fn hyperliquidity_nested_ranges_preserve_both_option_levels_and_real_empty_vectors() {
    let mut image = compact_image();
    let base = 0x3fc8;
    image[base + 32..base + 40].copy_from_slice(&19u64.to_le_bytes());
    image[base + 40..base + 48].copy_from_slice(&23u64.to_le_bytes());
    let wrap = |map| {
        branch([
            (0, map),
            (
                1,
                branch([(0, word_stream(&[23])), (1, word_stream(&[19]))]),
            ),
        ])
    };
    let empty = with_buffers(&image, &[]);
    assert_eq!(
        captured(&empty, 22),
        &wrap(branch([(2, reference_word(0))]))
    );
    // Logical order is row 2 (two elements), 3 (absent), 0 (empty), 1 (one).
    let mut ring = [0xeb; 160];
    for (i, key, len, id, amount) in [
        (2, 8u64, 2, 6, 11u64),
        (3, 5, 0, 0, 12),
        (0, 7, 0, 0, 13),
        (1, 2, 1, 8, 14),
    ] {
        let entry = &mut ring[i * 40..(i + 1) * 40];
        entry[..8].copy_from_slice(&key.to_le_bytes());
        if i == 3 {
            entry[8..16].copy_from_slice(&i64::MIN.to_le_bytes());
        } else {
            set_descriptor(entry, 8, len, id, len);
            entry[32..40].copy_from_slice(&amount.to_le_bytes());
        }
    }
    let mut a = [0xcd; 48];
    a[..4].copy_from_slice(&1u32.to_le_bytes());
    a[8..16].copy_from_slice(&77u64.to_le_bytes());
    a[16..24].copy_from_slice(&55u64.to_le_bytes());
    a[24..28].fill(0);
    a[40..48].copy_from_slice(&56u64.to_le_bytes());
    let mut b = [0xef; 24];
    b[..4].copy_from_slice(&1u32.to_le_bytes());
    b[8..16].copy_from_slice(&79u64.to_le_bytes());
    b[16..].copy_from_slice(&57u64.to_le_bytes());
    map_descriptor(&mut image, base, 4, 5, 2, 4);
    let element = branch([
        (
            0,
            branch([(0, word_stream(&[77, 79])), (1, word_stream(&[1, 0, 1]))]),
        ),
        (1, quantity_stream(&[55, 56, 57])),
    ]);
    let payload = branch([
        (0, quantity_stream(&[11, 13, 14])),
        (1, branch([(0, element), (1, word_stream(&[2, 0, 1]))])),
    ]);
    let values = branch([(0, payload), (1, word_stream(&[1, 0, 1, 1]))]);
    let expected = wrap(branch([
        (0, word_stream(&[8, 5, 7, 2])),
        (1, values),
        (2, word_stream(&[4])),
    ]));
    let report = with_buffers(&image, &[(5, &ring), (6, &a), (8, &b)]);
    assert_eq!(captured(&report, 22), &expected);
    let missing =
        |report: Node115RootReport| assert!(report.slots().nth(22).unwrap().capture.is_none());
    missing(with_buffers(&image, &[(5, &ring), (6, &a)]));
    missing(with_buffers(&image, &[(5, &ring), (6, &a), (8, &b[..23])]));
    b[3] = 1;
    missing(with_buffers(&image, &[(5, &ring), (6, &a), (8, &b)]));
    map_descriptor(&mut image, base, 4, 5, 3, 1);
    let absent = branch([(1, reference_word(0))]);
    let expected = wrap(branch([
        (0, word_stream(&[5])),
        (1, absent),
        (2, reference_word(1)),
    ]));
    assert_eq!(
        captured(&with_buffers(&image, &[(5, &ring)]), 22),
        &expected
    );
    map_descriptor(&mut image, base, 4, 5, 0, 1);
    let empty_vector = branch([
        (0, quantity_stream(&[13])),
        (1, branch([(1, reference_word(0))])),
    ]);
    let expected = wrap(branch([
        (0, word_stream(&[7])),
        (1, branch([(0, empty_vector), (1, reference_word(1))])),
        (2, reference_word(1)),
    ]));
    assert_eq!(
        captured(&with_buffers(&image, &[(5, &ring)]), 22),
        &expected
    );
}

fn times(values: &[(i64, u32)]) -> ReductionNode {
    let mut bytes = Vec::new();
    for &(sec, frac) in values {
        bytes.extend_from_slice(&sec.to_le_bytes());
        bytes.extend_from_slice(&frac.to_le_bytes());
    }
    digest(&bytes)
}

#[test]
fn oh_keeps_row_counts_vector_lengths_triples_and_two_quantity_streams_separate() {
    let mut image = compact_image();
    let base = 0x3d78;
    assert_eq!(
        captured(&with_buffers(&image, &[]), 52),
        &branch([(1, reference_word(0))])
    );
    let mut history = [0xdb; 120];
    for (physical, time, id, len) in [(2, 12u32, 8, 1), (0, 17, 0, 0), (1, 30, 9, 2)] {
        put_clock(&mut history, 40 * physical, 1970, 1, time, 1);
        set_descriptor(&mut history, 40 * physical + 16, len, id, len);
    }
    map_descriptor(&mut image, base, 3, 7, 5, 3);
    let mut payload = [0xbd; 96 * 3];
    let mut time_words = Vec::new();
    let mut first = Vec::new();
    let mut second = Vec::new();
    for (i, b) in payload.chunks_exact_mut(32).enumerate() {
        let a = i as u64 + 500;
        let z = u64::MAX - i as u64;
        first.push(a);
        second.push(z);
        b[..8].copy_from_slice(&a.to_le_bytes());
        b[8..16].copy_from_slice(&z.to_le_bytes());
        put_clock(b, 16, 1969, 365, 86_390 + i as u32, 91 - i as u32);
        time_words.push((i as i64 - 10, 91 - i as u32));
    }
    let child = branch([
        (0, times(&time_words)),
        (1, quantity_stream(&first)),
        (2, quantity_stream(&second)),
    ]);
    let records = branch([(0, child), (1, word_stream(&[3, 3, 3]))]);
    let nested = branch([(0, records), (1, word_stream(&[1, 0, 2]))]);
    let rows = branch([(0, times(&[(12, 1), (17, 1), (30, 1)])), (1, nested)]);
    let expected = branch([(0, rows), (1, word_stream(&[3]))]);
    let report = with_buffers(
        &image,
        &[(7, &history), (8, &payload[..96]), (9, &payload[96..])],
    );
    assert_eq!(captured(&report, 52), &expected);
    for tail in [&payload[96..287], &payload[96..96]] {
        let missing = with_buffers(&image, &[(7, &history), (8, &payload[..96]), (9, tail)]);
        assert!(missing.slots().nth(52).unwrap().capture.is_none());
    }
    map_descriptor(&mut image, base, 3, 7, 0, 1);
    let row = branch([(0, time_leaf(17, 1)), (1, branch([(1, reference_word(0))]))]);
    let expected = branch([(0, row), (1, reference_word(1))]);
    assert_eq!(
        captured(&with_buffers(&image, &[(7, &history)]), 52),
        &expected
    );
    history[32..40].fill(0xff);
    let bad = with_buffers(&image, &[(7, &history)]);
    assert!(bad.slots().nth(52).unwrap().capture.is_none());
}

#[test]
fn reserve_accumulators_reorder_all_eight_word_columns_and_handle_absent_clocks() {
    let mut image = compact_image();
    let base = 0x4038;
    assert_eq!(
        captured(&with_buffers(&image, &[]), 36),
        &branch([(2, reference_word(0))])
    );
    map_descriptor(&mut image, base, 3, 5, 2, 3);
    let mut ring = [0xae; 240];
    let one = [7u64, 11, 12, 13, 14, 15, 16, 1 << 63];
    let two = [6u64, 21, 22, 23, 24, 25, 26, 27];
    let three = [5u64, 31, 32, 33, 34, 35, 36, 37];
    for (i, row) in [(2, one), (0, two), (1, three)] {
        let item = &mut ring[i * 80..(i + 1) * 80];
        for (offset, word) in [0, 8, 16, 24, 32, 56, 64, 72].into_iter().zip(row) {
            item[offset..offset + 8].copy_from_slice(&word.to_le_bytes());
        }
        item[40..44].fill(0);
    }
    let expected = |optional| {
        let state = branch([
            (0, word_stream(&[11, 21, 31])),
            (1, word_stream(&[12, 22, 32])),
            (2, word_stream(&[13, 23, 33])),
            (3, optional),
            (4, word_stream(&[14, 24, 34])),
        ]);
        let values = branch([
            (0, word_stream(&[15, 25, 35])),
            (1, quantity_stream(&[16, 26, 36])),
            (2, word_stream(&[1 << 63, 27, 37])),
            (3, state),
        ]);
        branch([
            (0, word_stream(&[7, 6, 5])),
            (1, values),
            (2, word_stream(&[3])),
        ])
    };
    let absent = branch([(1, word_stream(&[0, 0, 0]))]);
    assert_eq!(
        captured(&with_buffers(&image, &[(5, &ring)]), 36),
        &expected(absent)
    );
    put_clock(&mut ring, 200, 1969, 365, 86_399, 103);
    put_clock(&mut ring, 120, 1970, 1, 0, 608);
    let present = branch([
        (0, times(&[(-1, 103), (0, 608)])),
        (1, word_stream(&[1, 0, 1])),
    ]);
    let complete = with_buffers(&image, &[(5, &ring)]);
    assert_eq!(captured(&complete, 36), &expected(present));
    ring[44..56].fill(0xd6);
    assert_eq!(with_buffers(&image, &[(5, &ring)]), complete);
    assert!(
        with_buffers(&image, &[(5, &ring[..239])])
            .slots()
            .nth(36)
            .unwrap()
            .capture
            .is_none()
    );
    ring.copy_within(0..8, 80);
    assert!(
        with_buffers(&image, &[(5, &ring)])
            .slots()
            .nth(36)
            .unwrap()
            .capture
            .is_none()
    );
}

#[test]
fn multi_sig_map_concatenates_members_but_counts_each_tree_individually() {
    let mut image = compact_image();
    let base = 0x4018;
    let wrap = |map| branch([(0, map)]);
    assert_eq!(
        captured(&with_buffers(&image, &[]), 35),
        &wrap(branch([(2, reference_word(0))]))
    );
    let mut rows = [0xd8; 168];
    // Two nonempty sets share one address, and one empty set has stale words.
    for (i, key, id, count, n) in [(2, 1u8, 7, 2, 96u64), (0, 2, 7, 0, 58), (1, 3, 8, 1, 14)] {
        let record = &mut rows[i * 56..(i + 1) * 56];
        record[..20].fill(key);
        set_descriptor(record, 24, id, 0, count);
        record[48..].copy_from_slice(&n.to_le_bytes());
    }
    let left = set_node(0, 0, &[4, 5], &[]);
    let right = set_node(0, 0, &[4], &[]);
    map_descriptor(&mut image, base, 3, 6, 2, 3);
    let inputs = [
        (6, rows.as_slice()),
        (7, left.as_slice()),
        (8, right.as_slice()),
    ];
    let from_ring = with_buffers(&image, &inputs);
    let keys = digest(&[[1; 20], [2; 20], [3; 20]].concat());
    let members = digest(&[[4; 20], [5; 20], [4; 20]].concat());
    let sets = branch([(0, members), (1, word_stream(&[2, 0, 1]))]);
    let values = branch([(0, sets), (1, word_stream(&[96, 58, 14]))]);
    let expected = wrap(branch([(0, keys), (1, values), (2, word_stream(&[3]))]));
    assert_eq!(captured(&from_ring, 35), &expected);
    assert!(
        with_buffers(&image, &inputs[..2])
            .slots()
            .nth(35)
            .unwrap()
            .capture
            .is_none()
    );

    let mut root = vec![0u8; 0x248];
    root[0x246] = 3;
    for (i, src) in [2, 0, 1].into_iter().enumerate() {
        let entry = &rows[src * 56..(src + 1) * 56];
        root[0x168 + 20 * i..0x168 + 20 * (i + 1)].copy_from_slice(&entry[..20]);
        root[32 * i..32 * (i + 1)].copy_from_slice(&entry[24..]);
    }
    map_descriptor(&mut image, base, 1 << 63, 1, 0, 3);
    let tree = with_buffers(&image, &[(1, &root), (7, &left), (8, &right)]);
    assert_eq!(tree, from_ring);
    root[64..72].copy_from_slice(&7u64.to_le_bytes());
    root[80..88].copy_from_slice(&2u64.to_le_bytes());
    let bad = with_buffers(&image, &[(1, &root), (7, &left)]);
    assert!(bad.slots().nth(35).unwrap().capture.is_none());
    map_descriptor(&mut image, base, 3, 6, 0, 1);
    let counts_only = branch([(1, reference_word(0))]);
    let expected = wrap(branch([
        (0, digest(&[2; 20])),
        (1, branch([(0, counts_only), (1, word_stream(&[58]))])),
        (2, reference_word(1)),
    ]));
    assert_eq!(captured(&with_buffers(&image, &inputs[..1]), 35), &expected);
}

#[test]
fn validator_stream_preserves_its_single_child_and_reverse_ordered_clock_fields() {
    let mut image = compact_image();
    let base = 0x37f0;
    let wrapper = |map, optional| {
        branch([(
            0,
            branch([
                (0, map),
                (1, optional),
                (
                    2,
                    branch([(0, word_stream(&[19])), (1, word_stream(&[17]))]),
                ),
            ]),
        )])
    };
    image[base + 48..base + 56].copy_from_slice(&17u64.to_le_bytes());
    image[base + 56..base + 64].copy_from_slice(&19u64.to_le_bytes());
    image[base + 4..base + 16].fill(0xbb);
    let absent = branch([(1, reference_word(0))]);
    let empty = branch([(2, reference_word(0))]);
    assert_eq!(
        captured(&with_buffers(&image, &[]), 48),
        &wrapper(empty, absent)
    );
    image[base] = 1;
    image[base + 8..base + 16].copy_from_slice(&(1u64 << 63).to_le_bytes());
    let present = branch([(0, word_stream(&[1 << 63])), (1, reference_word(1))]);
    let mut rows = [0xbc; 144];
    for (i, k, value) in [(2, 4, 0x01234567u64), (0, 9, 0xfedcba98)] {
        let record = &mut rows[i * 48..(i + 1) * 48];
        record[..20].fill(k);
        record[24..32].copy_from_slice(&value.to_le_bytes());
        put_clock(record, 32, 1970, 1, k as u32, 17 + k as u32);
    }
    map_descriptor(&mut image, base + 16, 3, 7, 2, 2);
    let expected = wrapper(
        branch([
            (0, digest(&[[4; 20], [9; 20]].concat())),
            (
                1,
                branch([
                    (0, times(&[(4, 21), (9, 26)])),
                    (1, word_stream(&[0x01234567, 0xfedcba98])),
                ]),
            ),
            (2, word_stream(&[2])),
        ]),
        present,
    );
    let ring = with_buffers(&image, &[(7, &rows)]);
    assert_eq!(captured(&ring, 48), &expected);
    let mut root = vec![0u8; 0x1f0];
    root[0x1ee] = 2;
    for (i, src) in [2, 0].into_iter().enumerate() {
        let entry = &rows[src * 48..(src + 1) * 48];
        root[0x110 + 20 * i..0x110 + 20 * (i + 1)].copy_from_slice(&entry[..20]);
        root[8 + 24 * i..8 + 24 * (i + 1)].copy_from_slice(&entry[24..]);
    }
    map_descriptor(&mut image, base + 16, 1 << 63, 8, 0, 2);
    assert_eq!(with_buffers(&image, &[(8, &root)]), ring);
    assert!(
        with_buffers(&image, &[])
            .slots()
            .nth(48)
            .unwrap()
            .capture
            .is_none()
    );
    image[base + 3] = 1;
    assert!(
        with_buffers(&image, &[(8, &root)])
            .slots()
            .nth(48)
            .unwrap()
            .capture
            .is_none()
    );
}

#[test]
fn spot_twap_tracker_keeps_two_map_shapes_and_seven_common_children_distinct() {
    let mut image = compact_image();
    let base = 0x3ce8;
    let zero = branch([(2, reference_word(0))]);
    let empty = branch([
        (0, branch([(1, reference_word(0))])),
        (1, zero.clone()),
        (2, zero),
    ]);
    assert_eq!(captured(&with_buffers(&image, &[]), 18), &empty);

    // The queue, both outer maps and both inner layouts use distinct bytes.
    set_descriptor(&mut image, base, 1, 1, 1);
    let mut queue = [0; 40];
    queue[..8].copy_from_slice(&79u64.to_le_bytes());
    put_clock(&mut queue, 8, 1969, 365, 86_399, 13);
    queue[20..].fill(97);
    map_descriptor(&mut image, base + 24, 3, 2, 2, 3);
    map_descriptor(&mut image, base + 56, 1, 3, 0, 1);
    let mut owners = [0xbe; 168];
    for (pos, key, id, n) in [(2, 7u8, 4, 1), (0, 2, 0, 0), (1, 5, 5, 1)] {
        owners[pos * 56..pos * 56 + 20].fill(key);
        map_descriptor(&mut owners, pos * 56 + 24, n, id, 0, n);
    }
    let mut alternate = [0xe8; 56];
    alternate[..20].fill(21);
    map_descriptor(&mut alternate, 24, 1, 6, 0, 1);
    let put = |target: &mut [u8], i: usize, word: u64| {
        target[i..i + 8].copy_from_slice(&word.to_le_bytes())
    };
    let mut first = [0xda; 112];
    let mut last = [0xcf; 112];
    for (r, n) in [(&mut first, 0u64), (&mut last, 10)] {
        put(r, 0, 114 + n);
        let b = &mut r[8..];
        put(b, 0, 1 + n);
        put(b, 8, 2 + n);
        put(b, 16, 3 + n);
        put(b, 24, n * 10);
        b[32..35].copy_from_slice(&[20 + n as u8, 21 + n as u8, (n / 10) as u8]);
        put(b, 40, 4 + n);
        put(b, 48, 5 + n);
        put(b, 56, 6 + n);
        put(b, 64, 7 + n);
        put_clock(b, 72, 1970, 1, 8 + n as u32, 9 + n as u32);
        b[84..].fill(33 + n as u8);
    }
    let mut other = [0x8d; 96];
    put(&mut other, 0, 133);
    put(&mut other, 8, 300);
    other[16] = 15;
    put(&mut other, 24, 301);
    put(&mut other, 32, 302);
    put(&mut other, 40, 303);
    put(&mut other, 48, 0);
    other[56..59].copy_from_slice(&[94, 93, 0]);
    put(&mut other, 64, 304);
    other[72..92].fill(98);
    let report = |last: &[u8], other: &[u8]| {
        with_buffers(
            &image,
            &[
                (1, &queue),
                (2, &owners),
                (3, &alternate),
                (4, &first),
                (5, last),
                (6, other),
            ],
        )
    };
    let queue_value = branch([
        (0, time_leaf(-1, 13)),
        (1, digest(&[97; 20])),
        (2, word_stream(&[79])),
    ]);
    let queue_node = branch([(0, queue_value), (1, reference_word(1))]);
    let common = branch([
        (0, digest(&[20, 30])),
        (1, digest(&[21, 31])),
        (2, word_stream(&[1, 11])),
        (3, branch([(0, word_stream(&[0, 1]))])),
        (4, quantity_stream(&[2, 12])),
        (5, word_stream(&[3, 13])),
        (
            6,
            branch([(0, quantity_stream(&[100])), (1, word_stream(&[0, 1]))]),
        ),
    ]);
    let seven = branch([
        (0, digest(&[[33; 20], [43; 20]].concat())),
        (1, common),
        (2, word_stream(&[4, 14])),
        (3, times(&[(8, 9), (18, 19)])),
        (4, quantity_stream(&[5, 15])),
        (5, quantity_stream(&[6, 16])),
        (6, word_stream(&[7, 17])),
    ]);
    let inner = branch([
        (0, word_stream(&[114, 124])),
        (1, seven),
        (2, word_stream(&[1, 0, 1])),
    ]);
    let outer = branch([
        (0, digest(&[[7; 20], [2; 20], [5; 20]].concat())),
        (1, inner),
        (2, word_stream(&[3])),
    ]);
    let second_common = branch([
        (0, digest(&[94])),
        (1, digest(&[93])),
        (2, word_stream(&[301])),
        (3, branch([(0, reference_word(0))])),
        (4, quantity_stream(&[302])),
        (5, word_stream(&[303])),
        (6, branch([(1, reference_word(0))])),
    ]);
    let four = branch([
        (0, digest(&[98; 20])),
        (
            1,
            branch([(0, digest(&[15])), (1, quantity_stream(&[300]))]),
        ),
        (2, second_common),
        (3, word_stream(&[304])),
    ]);
    let nested = branch([(0, word_stream(&[133])), (1, four), (2, reference_word(1))]);
    let second = branch([(0, digest(&[21; 20])), (1, nested), (2, reference_word(1))]);
    let expected = branch([(0, queue_node), (1, outer), (2, second)]);
    assert_eq!(captured(&report(&last, &other), 18), &expected);

    for (a, b) in [
        (&last[..111], other.as_slice()),
        (last.as_slice(), &other[..95]),
    ] {
        assert!(report(a, b).slots().nth(18).unwrap().capture.is_none());
    }
    other[58] = 2;
    assert!(
        report(&last, &other)
            .slots()
            .nth(18)
            .unwrap()
            .capture
            .is_none()
    );
}

fn dense_header(image: &mut [u8], at: usize, id: u64, len: u64) {
    set_descriptor(image, at, len, id, len);
    image[at + 48..at + 56].copy_from_slice(&len.to_le_bytes());
}

#[test]
fn compact_sub_accounts_hash_dense_members_and_each_separate_vector_length() {
    let mut image = compact_image();
    let base = 0x3c58;
    let zero = branch([(2, reference_word(0))]);
    assert_eq!(
        captured(&with_buffers(&image, &[]), 6),
        &branch([(0, zero.clone()), (1, zero)])
    );
    dense_header(&mut image, base, 1, 2);
    dense_header(&mut image, base + 72, 2, 2);
    let mut owners = [0xd5; 112];
    set_descriptor(&mut owners, 0, 2, 3, 2);
    owners[32..52].fill(2);
    set_descriptor(&mut owners, 56, 0, 0, 0);
    owners[88..108].fill(9);
    let mut reverse = [0xf7; 96];
    reverse[8..28].fill(8);
    reverse[28..48].fill(3);
    reverse[56..76].fill(7);
    reverse[76..96].fill(10);
    let mut entries = [0x81; 128];
    set_descriptor(&mut entries, 0, 0, 0, 0);
    entries[24..44].fill(17);
    entries[44..64].fill(23);
    set_descriptor(&mut entries, 64, 3, 4, 3);
    entries[88..108].fill(18);
    entries[108..128].fill(24);
    let read = |image: &[u8], a: &[u8], b: &[u8], c: &[u8], d: &[u8]| {
        with_buffers(image, &[(1, a), (2, b), (3, c), (4, d)])
    };
    let name = "山".as_bytes();
    let report = read(&image, &owners, &reverse, &entries, name);
    let details = branch([
        (
            0,
            digest(&[0u64.to_le_bytes().as_slice(), &3u64.to_le_bytes(), name].concat()),
        ),
        (1, digest(&[[17; 20], [18; 20]].concat())),
        (2, digest(&[[23; 20], [24; 20]].concat())),
    ]);
    let first = branch([
        (0, digest(&[[2; 20], [9; 20]].concat())),
        (1, branch([(0, details), (1, word_stream(&[2, 0]))])),
        (2, word_stream(&[2])),
    ]);
    let second = branch([
        (0, digest(&[[8; 20], [7; 20]].concat())),
        (1, digest(&[[3; 20], [10; 20]].concat())),
        (2, word_stream(&[2])),
    ]);
    assert_eq!(captured(&report, 6), &branch([(0, first), (1, second)]));
    owners[24..32].fill(0x02);
    reverse[48..56].fill(0x16);
    assert_eq!(read(&image, &owners, &reverse, &entries, name), report);
    for bad in [
        read(&image, &owners[..111], &reverse, &entries, name),
        read(&image, &owners, &reverse[..95], &entries, name),
        read(&image, &owners, &reverse, &entries[..127], name),
        read(&image, &owners, &reverse, &entries, &name[..2]),
        read(&image, &owners, &reverse, &entries, &[0xff; 3]),
    ] {
        assert!(bad.slots().nth(6).unwrap().capture.is_none());
    }
    for offset in [base + 16, base + 48, base + 72 + 16, base + 72 + 48] {
        let mut bad = image.clone();
        bad[offset] = 1;
        assert!(
            read(&bad, &owners, &reverse, &entries, name)
                .slots()
                .nth(6)
                .unwrap()
                .capture
                .is_none()
        );
    }
}

fn wide_node(parent: u64, edge: u16, keys: &[u8], children: &[u64]) -> Vec<u8> {
    let mut b = vec![0xf1; 0x170 + 8 * children.len()];
    b[0x160..0x168].copy_from_slice(&parent.to_le_bytes());
    b[0x168..0x16a].copy_from_slice(&edge.to_le_bytes());
    b[0x16a..0x16c].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    for (dst, key) in b[..0x160].chunks_exact_mut(32).zip(keys) {
        dst.fill(*key);
    }
    for (dst, id) in b[0x170..].chunks_exact_mut(8).zip(children) {
        dst.copy_from_slice(&id.to_le_bytes());
    }
    b
}

#[test]
fn staking_traverses_three_map_levels_with_a_separate_clocked_map_and_wide_set() {
    let base = 0x3f08;
    let mut image = compact_image();
    map_descriptor(&mut image, base, 2, 1, 1, 2);
    put_clock(&mut image, base + 64, 1970, 1, 13, 14);
    set_descriptor(&mut image, base + 80, 21, 22, 23);
    set_descriptor(&mut image, base + 104, 4, 1, 11);
    let mut outer = [0xb8; 112];
    for (i, key, id, n) in [(1, 51u64, 2, 2), (0, 50, 0, 0)] {
        let r = &mut outer[i * 56..(i + 1) * 56];
        r[..8].copy_from_slice(&key.to_le_bytes());
        map_descriptor(r, 8, n, id, 0, n);
        put_clock(r, 40, 1970, 1, key as u32, 0);
    }
    let mut middle = [0xdb; 208];
    for (i, key, id, n) in [(0, 10, 0, 0), (1, 19, 3, 1)] {
        let r = &mut middle[i * 104..(i + 1) * 104];
        r[..32].fill(key);
        map_descriptor(r, 32, n, id, 0, n);
        r[64..84].fill(key + 1);
        r[84..104].fill(key + 2);
    }
    let mut inner = [0xae; 32];
    inner[..20].fill(76);
    inner[24..].copy_from_slice(&79u64.to_le_bytes());
    let root = wide_node(0, 0, &[6], &[5, 6]);
    let left = wide_node(4, 0, &[1, 2, 3, 4, 5], &[]);
    let right = wide_node(4, 1, &[7, 8, 9, 10, 11], &[]);
    let read = |image: &[u8], a: &[u8], b: &[u8], c: &[u8]| {
        with_buffers(
            image,
            &[
                (1, &outer),
                (2, &middle),
                (3, a),
                (4, b),
                (5, &left),
                (6, c),
            ],
        )
    };
    let smallest = branch([
        (0, digest(&[76; 20])),
        (1, word_stream(&[79])),
        (2, word_stream(&[0, 1])),
    ]);
    let payload = branch([
        (0, smallest),
        (1, digest(&[[11; 20], [20; 20]].concat())),
        (2, digest(&[[12; 20], [21; 20]].concat())),
    ]);
    let nested = branch([
        (0, digest(&[[10; 32], [19; 32]].concat())),
        (1, payload),
        (2, word_stream(&[2, 0])),
    ]);
    let clocked = branch([(0, nested), (1, times(&[(51, 0), (50, 0)]))]);
    let expected_outer = branch([
        (0, word_stream(&[51, 50])),
        (1, clocked),
        (2, word_stream(&[2])),
    ]);
    let single = branch([
        (0, branch([(2, reference_word(0))])),
        (1, time_leaf(13, 14)),
    ]);
    let bytes: Vec<u8> = (1..=11).flat_map(|v| [v; 32]).collect();
    let set = branch([(0, digest(&bytes)), (1, word_stream(&[11]))]);
    let expected = branch([
        (0, expected_outer),
        (1, word_stream(&[22])),
        (2, single),
        (3, word_stream(&[23])),
        (4, word_stream(&[21])),
        (5, set),
    ]);
    assert_eq!(captured(&read(&image, &inner, &root, &right), 9), &expected);
    for (a, b, c) in [
        (&inner[..31], root.as_slice(), right.as_slice()),
        (&inner, &root[..0x17f], &right),
        (&inner, &root, &right[..0x16f]),
    ] {
        assert!(
            read(&image, a, b, c)
                .slots()
                .nth(9)
                .unwrap()
                .capture
                .is_none()
        );
    }
    let mut malformed = right.clone();
    malformed[0x168] = 0;
    assert!(
        read(&image, &inner, &root, &malformed)
            .slots()
            .nth(9)
            .unwrap()
            .capture
            .is_none()
    );
    set_descriptor(&mut image, base + 104, 4, u64::MAX, 11);
    assert!(
        read(&image, &inner, &root, &right)
            .slots()
            .nth(9)
            .unwrap()
            .capture
            .is_none()
    );
}

#[test]
fn compact_agents_visit_five_dense_tables_and_fan_out_optional_times() {
    let mut image = compact_image();
    for (i, n) in [2, 1, 1, 1, 1].into_iter().enumerate() {
        dense_header(&mut image, 0x3af0 + 72 * i, i as u64 + 1, n);
    }
    let mut a = [0xf7; 128];
    put_clock(&mut a, 0, 1970, 1, 100, 101);
    a[12..32].fill(15);
    a[40..60].fill(11);
    a[64..68].fill(0);
    a[76..96].fill(16);
    a[104..124].fill(12);
    let mut b = [0xda; 56];
    set_descriptor(&mut b, 0, 2, 6, 2);
    b[32..52].fill(21);
    let mut c = [0xd3; 48];
    c[8..28].fill(31);
    c[28..48].fill(32);
    let mut d = [0xba; 64];
    map_descriptor(&mut d, 0, 3, 8, 2, 2);
    d[40..60].fill(41);
    let mut e = [0xbc; 56];
    set_descriptor(&mut e, 8, 9, 0, 2);
    e[32..52].fill(51);
    let mut names = [0xdb; 112];
    set_descriptor(&mut names, 0, 3, 7, 3);
    names[24..28].fill(0);
    names[36..56].fill(23);
    set_descriptor(&mut names, 56, 0, 0, 0);
    put_clock(&mut names, 80, 1970, 1, 200, 201);
    names[92..112].fill(24);
    let mut queue = [0xdf; 24];
    set_descriptor(&mut queue, 0, 421, 422, 423);
    let mut node = wide_node(0, 0, &[52, 53], &[]);
    put_clock(&mut node, 20, 1970, 1, 54, 55);
    put_clock(&mut node, 52, 1970, 1, 56, 57);
    let buffers: [(u64, &[u8]); 9] = [
        (1, &a),
        (2, &b),
        (3, &c),
        (4, &d),
        (5, &e),
        (6, &names),
        (7, b"xyz"),
        (8, &queue),
        (9, &node),
    ];
    let report = with_buffers(&image, &buffers);
    let pair = branch([
        (
            0,
            branch([(0, time_leaf(100, 101)), (1, word_stream(&[1, 0]))]),
        ),
        (1, digest(&[[15; 20], [16; 20]].concat())),
    ]);
    let first = branch([
        (0, digest(&[[11; 20], [12; 20]].concat())),
        (1, pair),
        (2, word_stream(&[2])),
    ]);
    let table = |key: u8, value: ReductionNode| {
        branch([(0, digest(&[key; 20])), (1, value), (2, reference_word(1))])
    };
    let two = |value: ReductionNode| branch([(0, value), (1, word_stream(&[2]))]);
    let strings = [&3u64.to_le_bytes()[..], b"xyz", &0u64.to_le_bytes()].concat();
    let named = branch([
        (0, digest(&strings)),
        (
            1,
            branch([(0, time_leaf(200, 201)), (1, word_stream(&[0, 1]))]),
        ),
        (2, digest(&[[23; 20], [24; 20]].concat())),
    ]);
    let members = branch([
        (0, digest(&[[52; 20], [53; 20]].concat())),
        (1, times(&[(54, 55), (56, 57)])),
    ]);
    let expected = branch([
        (0, first),
        (1, table(21, two(named))),
        (2, table(31, digest(&[32; 20]))),
        (3, table(41, two(word_stream(&[423, 421])))),
        (4, table(51, two(members))),
    ]);
    assert_eq!(captured(&report, 3), &expected);
    for i in 0..buffers.len() {
        let mut bad = buffers;
        bad[i].1 = &bad[i].1[..bad[i].1.len() - 1];
        assert!(
            with_buffers(&image, &bad)
                .slots()
                .nth(3)
                .unwrap()
                .capture
                .is_none()
        );
    }
    for i in 0..5 {
        let mut bad = image.clone();
        bad[0x3af0 + 72 * i + 48] = 0;
        assert!(
            with_buffers(&bad, &buffers)
                .slots()
                .nth(3)
                .unwrap()
                .capture
                .is_none()
        );
    }
}

#[test]
fn pt_permutations_preserve_sparse_options_and_zero_word_partners() {
    let mut image = compact_image();
    let base = 0x3858;
    let b = &mut image[base..base + 176];
    let bits = (-0.0f64).to_bits();
    set_descriptor(b, 0, 1, 13, 0);
    set_descriptor(b, 32, 7, 8, bits);
    b[56] = 1;
    dense_header(b, 64, 1, 2);
    set_descriptor(b, 136, 2, 2, 2);
    b[160..168].copy_from_slice(&100u64.to_le_bytes());
    b[168..176].copy_from_slice(&101u64.to_le_bytes());
    let mut map = [0xeb; 128];
    let mut vector = [0xca; 160];
    for (i, n) in [(0, 10u64), (1, 20)] {
        let row = &mut map[64 * i..64 * (i + 1)];
        set_descriptor(row, 0, n, n + 1, n + 2);
        row[24..32].copy_from_slice(&(n + 3).to_le_bytes());
        row[40..60].fill(n as u8);
        let record = &mut vector[80 * i..80 * (i + 1)];
        set_descriptor(record, 0, i as u64, n + 4, n + 5);
        set_descriptor(record, 24, n + 6, n + 7, n + 8);
        record[48..56].copy_from_slice(&(n + 9).to_le_bytes());
        record[56..64].copy_from_slice(&(n + 10).to_le_bytes());
        record[64] = 1;
        record[65..69].copy_from_slice(&(n as u32).to_le_bytes());
        record[69] = (1 - i) as u8;
        record[70..74].copy_from_slice(&1234u32.to_le_bytes());
    }
    let read = |im: &[u8], m: &[u8], v: &[u8]| with_buffers(im, &[(1, m), (2, v)]);
    let main = branch([
        (
            0,
            branch([(0, word_stream(&[16, 26])), (1, word_stream(&[15, 25]))]),
        ),
        (1, quantity_stream(&[18, 28])),
        (
            2,
            branch([(0, quantity_stream(&[24])), (1, word_stream(&[0, 1]))]),
        ),
        (3, word_stream(&[19, 29])),
        (4, word_stream(&[17, 27])),
        (5, quantity_stream(&[20, 30])),
    ]);
    let packed = |bytes: &[u8], zeros: &[u64], tags: &[u64]| {
        branch([
            (0, branch([(0, digest(bytes)), (1, word_stream(zeros))])),
            (1, word_stream(tags)),
        ])
    };
    let records = branch([
        (0, main),
        (1, packed(&[10, 0, 0, 0, 20, 0, 0, 0], &[0, 0], &[1, 1])),
        (2, packed(&1234u32.to_le_bytes(), &[0], &[1, 0])),
    ]);
    let list = branch([(0, records), (1, word_stream(&[2]))]);
    let values = branch((0..4).map(|i| (i, quantity_stream(&[10 + i, 20 + i]))));
    let table = branch([
        (0, digest(&[[10; 20], [20; 20]].concat())),
        (1, values),
        (2, word_stream(&[2])),
    ]);
    let some = |value| branch([(0, value), (1, reference_word(1))]);
    let settings = branch([
        (0, word_stream(&[7])),
        (1, word_stream(&[8])),
        (2, word_stream(&[bits])),
        (3, some(word_stream(&[13]))),
        (4, digest(&[1])),
        (5, branch([(1, reference_word(0))])),
    ]);
    let expected = branch([
        (0, some(list)),
        (1, branch([(0, word_stream(&[100]))])),
        (2, table),
        (3, settings),
        (4, quantity_stream(&[101])),
    ]);
    assert_eq!(captured(&read(&image, &map, &vector), 53), &expected);
    for bad in [
        read(&image, &map[..127], &vector),
        read(&image, &map, &vector[..159]),
    ] {
        assert!(bad.slots().nth(53).unwrap().capture.is_none());
    }
    for offset in [0, 16, 64 + 16, 64 + 48, 136] {
        let mut bad = image.clone();
        bad[base + offset] = if offset == 136 { 1 } else { 3 };
        assert!(
            read(&bad, &map, &vector)
                .slots()
                .nth(53)
                .unwrap()
                .capture
                .is_none()
        );
    }
    for offset in [0, 64, 69] {
        let mut bad = vector;
        bad[offset] = 2;
        assert!(
            read(&image, &map, &bad)
                .slots()
                .nth(53)
                .unwrap()
                .capture
                .is_none()
        );
    }
}

#[test]
fn pt_missing_vector_ignores_payload_and_differs_from_a_present_empty_vector() {
    let mut image = compact_image();
    let field = 0x3858 + 136;
    let read = |image: &[u8]| {
        let report = with_buffers(image, &[]);
        let ReductionNode::Nested(children) = captured(&report, 53) else {
            panic!()
        };
        children[0].value.clone()
    };
    assert_eq!(
        read(&image),
        branch([
            (0, branch([(1, reference_word(0))])),
            (1, reference_word(1))
        ])
    );
    set_descriptor(&mut image, field, 1 << 63, 999, u64::MAX);
    assert_eq!(read(&image), branch([(1, reference_word(0))]));
}

#[test]
fn exchange_msc_preserves_all_twelve_children_and_a_fixed_array_of_three_vectors() {
    let mut image = compact_image();
    let base = 0x3908;
    let b = &mut image[base..base + 248];
    let bits = (-0.0f64).to_bits();
    set_descriptor(b, 0, 1, bits, 2);
    set_descriptor(b, 16, 2, 1, 2);
    set_descriptor(b, 64, 1, 2, 1);
    b[88] = 1;
    map_descriptor(b, 96, 2, 3, 1, 2);
    map_descriptor(b, 128, 2, 4, 0, 2);
    set_descriptor(b, 160, 7, 1, 11);
    set_descriptor(b, 184, 12, 13, 14);
    set_descriptor(b, 208, 5, 0, 2);
    put_clock(b, 232, 1970, 1, 15, 16);
    b[244] = 1;
    b[245] = 0;
    let mut left = [0; 32];
    set_descriptor(&mut left, 0, 17, 18, 19);
    left[24..].copy_from_slice(&20u64.to_le_bytes());
    let mut right = [0; 16];
    right[..8].copy_from_slice(&21u64.to_le_bytes());
    right[8..].copy_from_slice(&22u64.to_le_bytes());
    let mut first = [0xca; 80];
    let mut second = [0xbd; 112];
    for i in 0..2 {
        let a = &mut first[40 * i..40 * (i + 1)];
        a[..20].fill(23 + i as u8);
        a[24..32].copy_from_slice(&(25 + i as u64).to_le_bytes());
        a[32] = i as u8;
        let c = &mut second[56 * i..56 * (i + 1)];
        c[..20].fill(27 + i as u8);
        put_clock(c, 20, 1970, 1, 29 + i as u32, 31);
        c[32] = i as u8;
        c[33..53].fill(32 + i as u8);
    }
    let node = set_node(0, 0, &[34, 35], &[]);
    let inputs: [(u64, &[u8]); 5] = [
        (1, &left),
        (2, &right),
        (3, &first),
        (4, &second),
        (5, &node),
    ];
    let report = with_buffers(&image, &inputs);
    let two = |a: u8, b: u8| digest(&[[a; 20], [b; 20]].concat());
    let first_payload = branch([
        (0, word_stream(&[26, 25])),
        (1, branch([(0, word_stream(&[1, 0]))])),
    ]);
    let table = |keys, value| branch([(0, keys), (1, value), (2, word_stream(&[2]))]);
    let pairs = branch([
        (0, word_stream(&[17, 19, 21])),
        (1, quantity_stream(&[18, 20, 22])),
    ]);
    let records = branch([(0, pairs), (1, word_stream(&[2, 0, 1]))]);
    let array = branch([(0, records), (1, word_stream(&[3]))]);
    let typed = branch([(0, array), (1, branch([(0, reference_word(1))]))]);
    let some = |value| branch([(0, value), (1, reference_word(1))]);
    let setting = branch([(0, word_stream(&[7])), (1, digest(&[1]))]);
    let owners = branch([(0, digest(&[33; 20])), (1, word_stream(&[0, 1]))]);
    let second_payload = branch([(0, owners), (1, times(&[(29, 31), (30, 31)]))]);
    let expected = branch([
        (0, table(two(24, 23), first_payload)),
        (1, typed),
        (2, some(word_stream(&[bits]))),
        (
            3,
            branch([(0, word_stream(&[12])), (1, word_stream(&[11]))]),
        ),
        (4, digest(&[1])),
        (5, digest(&[0])),
        (6, some(setting)),
        (7, word_stream(&[14])),
        (8, time_leaf(15, 16)),
        (9, branch([(0, two(34, 35)), (1, word_stream(&[2]))])),
        (10, table(two(27, 28), second_payload)),
        (11, word_stream(&[13])),
    ]);
    assert_eq!(captured(&report, 58), &expected);
    for i in 0..inputs.len() {
        let mut bad = inputs;
        bad[i].1 = &bad[i].1[..bad[i].1.len() - 1];
        assert!(
            with_buffers(&image, &bad)
                .slots()
                .nth(58)
                .unwrap()
                .capture
                .is_none()
        );
    }
    for at in [0, 88, 168] {
        let mut bad = image.clone();
        bad[base + at] = 3;
        assert!(
            with_buffers(&bad, &inputs)
                .slots()
                .nth(58)
                .unwrap()
                .capture
                .is_none()
        );
    }
    image[base + 168] = 2;
    let none = with_buffers(&image, &inputs);
    let ReductionNode::Nested(children) = captured(&none, 58) else {
        panic!()
    };
    assert_eq!(children[6].value, branch([(1, reference_word(0))]));
    image[base + 160..base + 168].fill(0xff);
    assert_eq!(none, with_buffers(&image, &inputs));
}

#[test]
fn delayed_actions_mix_supported_variants_without_renumbering_or_reordering_tags() {
    let mut image = compact_image();
    let base = 0x40c0;
    for i in 0..3 {
        map_descriptor(&mut image, base + 32 * i, 2, i as u64 + 1, 1, 2);
    }
    let bits = (-0.0f64).to_bits();
    set_descriptor(&mut image, base + 96, 77, 78, bits);
    let mut schedule = [0xbc; 80];
    put_clock(&mut schedule, 0, 1970, 1, 10, 11);
    put_clock(&mut schedule, 40, 1970, 1, 12, 13);
    set_descriptor(&mut schedule, 16, 0, 0, 0);
    let tags = [91u64, 18, 28, 35, 37, 39, 59, 65, 84, 18, 65, 91];
    set_descriptor(&mut schedule, 56, 12, 4, 12);
    let mut amounts = [0xee; 64];
    let mut dates = [0xcc; 64];
    for i in 0..2 {
        amounts[i * 32..i * 32 + 20].fill(21 + i as u8);
        dates[i * 32..i * 32 + 20].fill(23 + i as u8);
        amounts[i * 32 + 24..i * 32 + 32].copy_from_slice(&(25 + i as u64).to_le_bytes());
        put_clock(&mut dates, i * 32 + 20, 1970, 1, 27 + i as u32, 29);
    }
    let mut records = vec![0xed; 328 * tags.len()];
    for (i, row) in records.chunks_exact_mut(328).enumerate() {
        set_descriptor(row, 0, (i % 2) as u64, 31, 0x86 + tags[i]);
        row[256..264].copy_from_slice(&32u64.to_le_bytes());
        row[264..272].copy_from_slice(&33u64.to_le_bytes());
        row[272..292].fill(34);
        row[292] = 1;
        row[293] = (i % 2) as u8;
        row[294..326].fill(35 + (i % 2) as u8);
        let p = &mut row[24..256];
        match tags[i] {
            91 => p[..8].copy_from_slice(&(40 + i as u64).to_le_bytes()),
            18 => set_descriptor(p, 0, u64::from(i == 1), 41, 0),
            28 => p[0] = 1,
            35 | 37 => {
                set_descriptor(p, 0, 42, 43, 0);
                p[12] = 1;
            }
            39 => {
                p[..4].copy_from_slice(&44u32.to_le_bytes());
                p[4..8].copy_from_slice(&45u32.to_le_bytes());
                p[8] = 0;
            }
            59 | 84 => set_descriptor(p, 0, 46, 1, 0),
            65 => p[0] = if i == 7 { 2 } else { 0 },
            _ => unreachable!(),
        }
    }
    let read = |a: &[u8], b: &[u8], c: &[u8], d: &[u8]| {
        with_buffers(&image, &[(1, a), (2, b), (3, c), (4, d)])
    };
    let report = read(&schedule, &amounts, &dates, &records);
    let word = |x| word_stream(&[x]);
    let u32_leaf = |n: u32| digest(&n.to_le_bytes());
    let one = |payload| branch([(0, payload)]);
    let variants = branch([
        (18, one(branch([(0, word(41)), (1, word_stream(&[1, 0]))]))),
        (28, branch([(0, digest(&[1])), (1, word(0))])),
        (35, branch([(0, u32_leaf(43)), (1, word(42))])),
        (
            37,
            branch([(0, u32_leaf(43)), (1, digest(&[1])), (2, word(42))]),
        ),
        (
            39,
            branch([(0, u32_leaf(45)), (1, digest(&[0])), (2, u32_leaf(44))]),
        ),
        (59, branch([(0, word(46)), (1, digest(&[1]))])),
        (
            65,
            one(branch([(0, digest(&[0])), (1, word_stream(&[0, 1]))])),
        ),
        (84, branch([(0, word(46)), (1, one(word(1)))])),
        (91, one(word_stream(&[40, 51]))),
        (92, word_stream(&tags)),
    ]);
    let marker = word_stream(&[0, 1].repeat(6));
    let source = branch([
        (0, digest(&[35; 32 * 6])),
        (1, digest(&[36; 20 * 6])),
        (2, marker.clone()),
    ]);
    let delayed = branch([
        (0, digest(&[34; 20 * 12])),
        (1, variants),
        (
            2,
            branch([(0, word_stream(&[32; 12])), (1, word_stream(&[33; 12]))]),
        ),
        (3, digest(&[1; 12])),
        (4, branch([(0, word_stream(&[31; 6])), (1, marker)])),
        (5, source),
    ]);
    let map = |keys, values| branch([(0, keys), (1, values), (2, word(2))]);
    let lists = branch([(0, delayed), (1, word_stream(&[12, 0]))]);
    let expected = branch([
        (0, map(times(&[(12, 13), (10, 11)]), lists)),
        (
            1,
            map(
                digest(&[[22; 20], [21; 20]].concat()),
                word_stream(&[26, 25]),
            ),
        ),
        (
            2,
            map(
                digest(&[[24; 20], [23; 20]].concat()),
                times(&[(28, 29), (27, 29)]),
            ),
        ),
        (3, word(77)),
        (4, word(78)),
        (5, word(bits)),
    ]);
    assert_eq!(captured(&report, 41), &expected);
    for mask in 1..8 {
        let mut tree_image = image.clone();
        let mut data = vec![
            schedule.to_vec(),
            amounts.to_vec(),
            dates.to_vec(),
            records.clone(),
        ];
        for (i, (stride, count, size, slots)) in [
            (40, 0x196, 0x198, [(0, 0x110, 12), (16, 8, 24)]),
            (32, 0x13e, 0x140, [(0, 0x60, 20), (24, 8, 8)]),
            (32, 0x16a, 0x170, [(0, 8, 20), (20, 0xe4, 12)]),
        ]
        .into_iter()
        .enumerate()
        {
            if mask & (1 << i) != 0 {
                tracker_leaf(&mut data[i], stride, 1, count, size, slots);
                map_descriptor(&mut tree_image, base + i * 32, 1 << 63, i as u64 + 1, 0, 2);
                let mut short = data.clone();
                short[i].pop();
                assert!(
                    tracker_report(&tree_image, &short)
                        .slots()
                        .nth(41)
                        .unwrap()
                        .capture
                        .is_none()
                );
                let mut wrong = data.clone();
                wrong[i][count] = 3;
                assert!(
                    tracker_report(&tree_image, &wrong)
                        .slots()
                        .nth(41)
                        .unwrap()
                        .capture
                        .is_none()
                );
                let mut duplicate = data.clone();
                let (_, start, width) = slots[0];
                duplicate[i].copy_within(start..start + width, start + width);
                assert!(
                    tracker_report(&tree_image, &duplicate)
                        .slots()
                        .nth(41)
                        .unwrap()
                        .capture
                        .is_none()
                );
            }
        }
        let mixed = tracker_report(&tree_image, &data);
        assert_eq!(captured(&mixed, 41), &expected, "mask {mask}");
    }
    for bad in [
        read(&schedule[..79], &amounts, &dates, &records),
        read(&schedule, &amounts[..63], &dates, &records),
        read(&schedule, &amounts, &dates[..63], &records),
        read(&schedule, &amounts, &dates, &records[..records.len() - 1]),
    ] {
        assert!(bad.slots().nth(41).unwrap().capture.is_none());
    }
    for offset in [0, 293, 328 + 24, 7 * 328 + 24, 8 * 328 + 32] {
        let mut bad = records.clone();
        bad[offset] = 3;
        assert!(
            read(&schedule, &amounts, &dates, &bad)
                .slots()
                .nth(41)
                .unwrap()
                .capture
                .is_none()
        );
    }
    let supported = [
        0, 1, 5, 6, 7, 8, 11, 15, 19, 22, 26, 29, 31, 32, 33, 34, 38, 40, 42, 44, 47, 48, 49, 51,
        53, 54, 55, 57, 58, 61, 62, 63, 64, 69, 70, 72, 73, 74, 76, 80, 81, 82, 85, 88,
    ];
    let supported = [
        0, 1, 5, 6, 7, 8, 11, 15, 19, 22, 23, 26, 29, 31, 32, 33, 34, 38, 40, 42, 43, 44, 45, 47,
        48, 49, 50, 51, 53, 54, 55, 56, 57, 58, 60, 61, 62, 63, 64, 66, 67, 69, 70, 71, 72, 73, 74,
        76, 77, 78, 80, 81, 82, 83, 85, 88,
    ];
    let supported = [
        0, 1, 5, 6, 7, 8, 11, 15, 16, 19, 22, 23, 26, 29, 30, 31, 32, 33, 34, 38, 40, 41, 42, 43,
        44, 45, 46, 47, 48, 49, 50, 51, 53, 54, 55, 56, 57, 58, 60, 61, 62, 63, 64, 66, 67, 69, 70,
        71, 72, 73, 74, 76, 77, 78, 80, 81, 82, 83, 85, 86, 87, 88,
    ];
    let supported = [
        0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 16, 19, 22, 23, 26, 29, 30, 31, 32, 33, 34, 38,
        40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 53, 54, 55, 56, 57, 58, 60, 61, 62, 63, 64,
        66, 67, 69, 70, 71, 72, 73, 74, 76, 77, 78, 80, 81, 82, 83, 85, 86, 87, 88,
    ];
    let supported = [
        0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 16, 19, 22, 23, 24, 25, 26, 29, 30, 31, 32, 33,
        34, 36, 38, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 53, 54, 55, 56, 57, 58, 60, 61,
        62, 63, 64, 66, 67, 69, 70, 71, 72, 73, 74, 76, 77, 78, 79, 80, 81, 82, 83, 85, 86, 87, 88,
        89,
    ];
    let supported = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 19, 22, 23, 24, 25, 26, 29, 30,
        31, 32, 33, 34, 36, 38, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 53, 54, 55, 56, 57,
        58, 60, 61, 62, 63, 64, 66, 67, 69, 70, 71, 72, 73, 74, 76, 77, 78, 79, 80, 81, 82, 83, 85,
        86, 87, 88, 89,
    ];
    let supported = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 19, 22, 23, 24, 25, 26, 29, 30,
        31, 32, 33, 34, 36, 38, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56,
        57, 58, 60, 61, 62, 63, 64, 66, 67, 69, 70, 71, 72, 73, 74, 76, 77, 78, 79, 80, 81, 82, 83,
        85, 86, 87, 88, 89,
    ];
    let supported = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 22, 23, 24, 25, 26, 29,
        30, 31, 32, 33, 34, 36, 38, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
        56, 57, 58, 60, 61, 62, 63, 64, 66, 67, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81,
        82, 83, 85, 86, 87, 88, 89,
    ];
    let supported = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 22, 23, 24, 25, 26, 27,
        29, 30, 31, 32, 33, 34, 36, 38, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54,
        55, 56, 57, 58, 60, 61, 62, 63, 64, 66, 67, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80,
        81, 82, 83, 85, 86, 87, 88, 89,
    ];
    // Other actions with independent positive collector fixtures.
    let supported = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 19, 21, 22, 23, 24, 25, 26,
        27, 29, 30, 31, 32, 33, 34, 36, 38, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53,
        54, 55, 56, 57, 58, 60, 61, 62, 63, 64, 66, 67, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
        80, 81, 82, 83, 85, 86, 87, 88, 89, 90,
    ];
    for raw in (0x86..0x86 + 92)
        .filter(|n| !tags.contains(&(n - 0x86)) && !supported.contains(&(n - 0x86)))
        .chain([0x61u64, 0x86 + 92, u64::MAX])
    {
        records[16..24].copy_from_slice(&raw.to_le_bytes());
        assert!(
            read(&schedule, &amounts, &dates, &records)
                .slots()
                .nth(41)
                .unwrap()
                .capture
                .is_none(),
            "{raw:#x}"
        );
    }
}

#[test]
fn validator_vote_tracker_keeps_sparse_keys_and_traverses_both_member_columns() {
    let mut image = compact_image();
    let base = 0x4058;
    map_descriptor(&mut image, base, 6, 1, 5, 6);
    set_descriptor(&mut image, base + 32, 1, 2, 3);
    image[base + 56..base + 64].copy_from_slice(&4u64.to_le_bytes());
    image[base + 64] = 1;
    let mut entries = vec![0xdf; 304 * 6];
    let tags = [0u64, 1, 2, 3, 4, 6];
    let start = (1u64 << 63) + 13;
    for (i, b) in entries.chunks_exact_mut(304).enumerate() {
        b[..8].copy_from_slice(&(start + tags[i]).to_le_bytes());
        match tags[i] {
            0 | 2 | 3 | 4 => {
                set_descriptor(b, 8, 1, 10 + i as u64, 1);
                b[32..52].fill(1);
            }
            1 => {
                b[8] = 0;
                b[9..29].fill(10);
            }
            6 => {
                b[8..16].copy_from_slice(&11u64.to_le_bytes());
                for j in 0..4 {
                    b[16 + 20 * j..36 + 20 * j].fill(12 + j as u8);
                }
            }
            _ => unreachable!(),
        }
        let v = &mut b[176..304];
        set_descriptor(v, 0, 0, 0, 0);
        map_descriptor(v, 24, 0, 0, 0, 0);
        v[56..64].copy_from_slice(&(20 + i as u64).to_le_bytes());
        v[64..72].copy_from_slice(&26u64.to_le_bytes());
        map_descriptor(v, 72, 0, 0, 0, 0);
        v[104..112].copy_from_slice(&27u64.to_le_bytes());
        put_clock(v, 112, 1970, 1, 28 + i as u32, 34);
        v[124] = (i % 2) as u8;
    }
    let first = &mut entries[304 * 5 + 176..];
    set_descriptor(first, 0, 2, 15, 2);
    map_descriptor(first, 24, 2, 2, 0, 2);
    map_descriptor(first, 72, 1, 3, 0, 1);
    let mut groups = [0x88; 80];
    map_descriptor(&mut groups, 0, 1, 4, 0, 1);
    groups[32] = 1;
    map_descriptor(&mut groups, 40, 0, 0, 0, 0);
    groups[72] = 0;
    let mut balance = [0xec; 32];
    balance[..20].fill(36);
    balance[24..].copy_from_slice(&37u64.to_le_bytes());
    let mut pair = [0; 64];
    map_descriptor(&mut pair, 0, 2, 5, 1, 2);
    map_descriptor(&mut pair, 32, 1, 6, 0, 1);
    let left = [[38; 20], [39; 20]].concat();
    let inputs: [(u64, &[u8]); 11] = [
        (1, &entries),
        (2, &groups),
        (3, &balance),
        (4, &pair),
        (5, &left),
        (6, &[40; 20]),
        (10, b"a"),
        (12, b"b"),
        (13, b"c"),
        (14, b"d"),
        (15, b"hi"),
    ];
    let report = with_buffers(&image, &inputs);
    let word = |n| word_stream(&[n]);
    let name = |c: u8| digest(&[1, 0, 0, 0, 0, 0, 0, 0, c]);
    let address = |c: u8| digest(&[c; 20]);
    let unit = || digest(&[]);
    let keys = branch([
        (0, name(b'a')),
        (1, address(10)),
        (2, digest(&[0])),
        (3, name(b'b')),
        (4, address(1)),
        (5, name(b'c')),
        (6, digest(&[1])),
        (7, name(b'd')),
        (8, digest(&[1])),
        (10, word(11)),
        (11, address(12)),
        (12, address(13)),
        (13, address(14)),
        (14, address(15)),
        (15, word_stream(&[6, 0, 1, 2, 3, 4])),
    ]);
    let map = |k, v, n| branch([(0, k), (1, v), (2, n)]);
    let pair = branch([
        (
            0,
            map(digest(&[[39; 20], [38; 20]].concat()), unit(), word(2)),
        ),
        (1, map(address(40), unit(), word(1))),
    ]);
    let grouped = branch([
        (0, branch([(0, unit()), (1, word_stream(&[1, 0]))])),
        (1, map(unit(), pair, word_stream(&[1, 0]))),
    ]);
    let records = map(unit(), grouped, word_stream(&[2, 0, 0, 0, 0, 0]));
    let mut names = 2u64.to_le_bytes().to_vec();
    names.extend_from_slice(b"hi");
    names.extend_from_slice(&[0; 40]);
    let doubles = |a, b| branch([(0, a), (1, b), (2, unit())]);
    let payload = branch([
        (0, digest(&names)),
        (
            1,
            doubles(
                word_stream(&[25, 20, 21, 22, 23, 24]),
                word_stream(&[26; 6]),
            ),
        ),
        (2, records),
    ]);
    let balances = map(
        address(36),
        quantity_stream(&[37]),
        word_stream(&[1, 0, 0, 0, 0, 0]),
    );
    let values = branch([
        (
            0,
            times(&[(33, 34), (28, 34), (29, 34), (30, 34), (31, 34), (32, 34)]),
        ),
        (1, payload),
        (2, digest(&[1, 0, 1, 0, 1, 0])),
        (3, branch([(0, balances), (1, word_stream(&[27; 6]))])),
    ]);
    let expected = branch([
        (0, branch([(0, word(2)), (1, word(1))])),
        (1, map(keys, values, word(6))),
        (2, digest(&[1])),
        (3, doubles(word(3), word(4))),
    ]);
    assert_eq!(captured(&report, 39), &expected);
    for i in 0..inputs.len() {
        let mut bad = inputs;
        bad[i].1 = &bad[i].1[..bad[i].1.len() - 1];
        assert!(
            with_buffers(&image, &bad)
                .slots()
                .nth(39)
                .unwrap()
                .capture
                .is_none()
        );
    }
    for raw in [0, start - 1, start + 5, start + 7, u64::MAX] {
        let mut changed = entries.clone();
        changed[..8].copy_from_slice(&raw.to_le_bytes());
        let mut bad = inputs;
        bad[0].1 = &changed;
        assert!(
            with_buffers(&image, &bad)
                .slots()
                .nth(39)
                .unwrap()
                .capture
                .is_none()
        );
    }
}

#[test]
fn spot_books_keep_paired_side_wrapper_and_dense_indices_across_books() {
    let mut image = compact_image();
    set_descriptor(&mut image, 0x3ad8, 2, 1, 2);
    let mut books = [0; 576];
    dense_header(&mut books, 0, 2, 1);
    dense_header(&mut books, 56, 3, 1);
    books[152..160].copy_from_slice(&1u64.to_le_bytes());
    books[160..168].copy_from_slice(&2u64.to_le_bytes());
    map_descriptor(&mut books, 168, 1, 6, 0, 1);
    map_descriptor(&mut books, 200, 1, 7, 0, 1);
    map_descriptor(&mut books, 232, 1, 10, 0, 1);
    set_descriptor(&mut books, 264, 3, 4, 5);
    set_descriptor(&mut books, 552, 6, 7, 8);
    let mut flat = [0; 24];
    set_descriptor(&mut flat, 0, 0xdead, 9, 10);
    let mut table = [0; 160];
    dense_header(&mut table, 0, 4, 1);
    dense_header(&mut table, 56, 5, 1);
    table[136..156].fill(11);
    let mut a = [12; 32];
    a[24..].copy_from_slice(&13u64.to_le_bytes());
    let mut b = [14; 32];
    b[24..].copy_from_slice(&15u64.to_le_bytes());
    let mut side1 = [0; 136];
    set_descriptor(&mut side1, 0, 16, 1, 17);
    set_descriptor(&mut side1, 40, 1, 18, 0);
    map_descriptor(&mut side1, 56, 1, 8, 0, 1);
    map_descriptor(&mut side1, 88, 1, 9, 0, 1);
    side1[120..128].copy_from_slice(&19u64.to_le_bytes());
    side1[128..].copy_from_slice(&20u64.to_le_bytes());
    let mut side2 = [0; 136];
    set_descriptor(&mut side2, 0, 21, 0, 222);
    set_descriptor(&mut side2, 24, 1, 22, 0);
    side2[120..128].copy_from_slice(&23u64.to_le_bytes());
    side2[128..].copy_from_slice(&24u64.to_le_bytes());
    let mut queue = [0; 32];
    set_descriptor(&mut queue, 0, 25, 26, 0);
    put_clock(&mut queue, 16, 1970, 1, 27, 28);
    let mut map = [0; 24];
    set_descriptor(&mut map, 0, 29, 30, 31);
    let mut account = [0; 112];
    account[..20].fill(32);
    map_descriptor(&mut account, 24, 2, 11, 1, 2);
    set_descriptor(&mut account, 88, 12, 0, 2);
    let mut ring = [0; 16];
    ring[..8].copy_from_slice(&33u64.to_le_bytes());
    ring[8..].copy_from_slice(&34u64.to_le_bytes());
    let mut node = [0; 0x68];
    set_descriptor(&mut node, 0, 0, 35, 36);
    node[0x62] = 2;
    let inputs: [(u64, &[u8]); 12] = [
        (1, &books),
        (2, &flat),
        (3, &table),
        (4, &a),
        (5, &b),
        (6, &side1),
        (7, &side2),
        (8, &queue),
        (9, &map),
        (10, &account),
        (11, &ring),
        (12, &node),
    ];
    let report = with_buffers(&image, &inputs);
    let word = |n| word_stream(&[n]);
    let pair = |lo: u32, hi: u64| branch([(0, digest(&lo.to_le_bytes())), (1, word(hi))]);
    let tagged = |n, order: &[u64]| branch([(0, word(n)), (1, word_stream(order))]);
    let map = |k, v, n| branch([(0, k), (1, v), (2, n)]);
    let counts = || word_stream(&[1, 0]);
    let queue_entry = branch([(0, time_leaf(27, 28)), (1, pair(26, 25))]);
    let levels = branch([
        (0, tagged(17, &[1, 0])),
        (1, tagged(22, &[0, 1])),
        (2, map(pair(30, 29), word(31), counts())),
        (3, branch([(0, queue_entry), (1, counts())])),
        (4, tagged(18, &[1, 0])),
        (
            5,
            branch([(0, quantity_stream(&[19, 23])), (1, word_stream(&[20, 24]))]),
        ),
    ]);
    let sides = map(word_stream(&[16, 21]), levels, word_stream(&[1, 1, 0, 0]));
    let wrapped = branch([(0, branch([(0, sides)])), (1, word_stream(&[2, 2]))]);
    let dense = branch([
        (0, map(word(13), digest(&[12; 16]), word(1))),
        (1, map(digest(&[14; 16]), word(15), word(1))),
    ]);
    let addresses = branch([(0, map(digest(&[11; 20]), dense, counts()))]);
    let counters = branch([
        (0, branch([(1, word_stream(&[0, 0]))])),
        (1, counts()),
        (2, word_stream(&[2, 0])),
    ]);
    let account_values = branch([
        (0, branch([(0, word_stream(&[35, 36])), (1, word(2))])),
        (1, branch([(0, word_stream(&[34, 33])), (1, word(2))])),
        (2, branch([(2, word(0))])),
    ]);
    let values = branch([
        (0, wrapped),
        (1, map(word(9), word(10), counts())),
        (2, addresses),
        (3, counters),
        (4, word_stream(&[4, 7])),
        (5, map(digest(&[32; 20]), account_values, counts())),
        (6, quantity_stream(&[3, 6])),
        (7, quantity_stream(&[5, 8])),
    ]);
    assert_eq!(captured(&report, 2), &branch([(0, values), (1, word(2))]));
    for i in 0..inputs.len() {
        let mut bad = inputs;
        bad[i].1 = &bad[i].1[..bad[i].1.len() - 1];
        assert!(
            with_buffers(&image, &bad)
                .slots()
                .nth(2)
                .unwrap()
                .capture
                .is_none(),
            "allocation {i}"
        );
    }
    for (idx, offset) in [
        (0, 48),
        (0, 104),
        (0, 144),
        (2, 48),
        (2, 104),
        (5, 8),
        (9, 80),
        (9, 96),
        (11, 0x62),
    ] {
        let mut bad = inputs;
        let mut buf = bad[idx].1.to_vec();
        buf[offset] = 3;
        bad[idx].1 = &buf;
        assert!(
            with_buffers(&image, &bad)
                .slots()
                .nth(2)
                .unwrap()
                .capture
                .is_none(),
            "allocation {idx}, byte {offset}"
        );
    }
}

#[test]
fn dexes_reduce_four_groups_and_share_book_values_without_losing_per_dex_lengths() {
    let mut image = compact_image();
    set_descriptor(&mut image, 0x3ac0, 2, 1, 2);
    set_descriptor(&mut image, 0x3ad8, 1, 2, 1);
    let mut dexes = [0; 1024];
    set_descriptor(&mut dexes, 0, 1, 2, 1);
    let mut book = [0; 288];
    map_descriptor(&mut book, 200, 1, 21, 0, 1);
    set_descriptor(&mut book, 264, 1, 2, 3);
    let mut level = [0; 136];
    set_descriptor(&mut level, 0, 4, 1, 5);
    let mut dense = [[0; 24]; 4];
    for (i, entry) in dense.iter_mut().enumerate() {
        dense_header(&mut dexes, 24 + 72 * i, 3 + i as u64, 1);
        set_descriptor(entry, 0, 999, 10 + i as u64, 14 + i as u64);
    }
    map_descriptor(&mut dexes, 312, 1, 7, 0, 1);
    let mut series = [0; 32];
    series[..8].copy_from_slice(&18u64.to_le_bytes());
    set_descriptor(&mut series, 8, 2, 8, 2);
    let mut data = [0; 16];
    data[..8].copy_from_slice(&19u64.to_le_bytes());
    data[8..].copy_from_slice(&20u64.to_le_bytes());
    set_descriptor(&mut dexes, 344, 21, 22, 9);
    set_descriptor(&mut dexes, 360, 9, 0, 2);
    dexes[384] = 1;
    let mut node = [0; 0x68];
    set_descriptor(&mut node, 0, 0, 23, 24);
    node[0x62] = 2;
    set_descriptor(&mut dexes, 392, 1, 10, 1);
    let mut events = [25; 40];
    events[..8].copy_from_slice(&26u64.to_le_bytes());
    put_clock(&mut events, 8, 1970, 1, 27, 28);
    map_descriptor(&mut dexes, 416, 1, 11, 0, 1);
    map_descriptor(&mut dexes, 448, 1, 12, 0, 1);
    let mut left = [29; 56];
    let mut right = [30; 56];
    map_descriptor(&mut left, 24, 1, 13, 0, 1);
    map_descriptor(&mut right, 24, 1, 14, 0, 1);
    let mut large = [0; 112];
    set_descriptor(&mut large, 0, 31, 32, 33);
    set_descriptor(&mut large, 24, 34, 35, 0);
    large[40..43].copy_from_slice(&[1, 0, 1]);
    set_descriptor(&mut large, 48, 36, 37, 38);
    large[72..80].copy_from_slice(&39u64.to_le_bytes());
    put_clock(&mut large, 80, 1970, 1, 40, 41);
    large[92..112].fill(42);
    let mut small = [0; 96];
    set_descriptor(&mut small, 0, 43, 44, 1);
    set_descriptor(&mut small, 24, 45, 46, 47);
    small[56..59].copy_from_slice(&[0, 1, 0]);
    small[64..72].copy_from_slice(&48u64.to_le_bytes());
    small[72..92].fill(49);
    map_descriptor(&mut dexes, 480, 1, 15, 0, 1);
    let mut names = [0; 120];
    names[..8].copy_from_slice(&50u64.to_le_bytes());
    for (p, id) in [(8, 16), (32, 17), (56, 18), (80, 20)] {
        set_descriptor(&mut names, p, 1, id, 1);
    }
    put_clock(&mut names, 104, 1970, 1, 51, 52);
    let mut extra = [0; 24];
    set_descriptor(&mut extra, 0, 1, 19, 1);
    let inputs: [(u64, &[u8]); 21] = [
        (1, &dexes),
        (2, &book),
        (3, &dense[0]),
        (4, &dense[1]),
        (5, &dense[2]),
        (6, &dense[3]),
        (7, &series),
        (8, &data),
        (9, &node),
        (10, &events),
        (11, &left),
        (12, &right),
        (13, &large),
        (14, &small),
        (15, &names),
        (16, b"a"),
        (17, b"b"),
        (18, &extra),
        (19, b"c"),
        (20, b"d"),
        (21, &level),
    ];
    let report = with_buffers(&image, &inputs);
    let ReductionNode::Nested(spot) = captured(&report, 2) else {
        panic!()
    };
    let word = |n| word_stream(&[n]);
    let qty = |n| quantity_stream(&[n]);
    let bit = |n| digest(&[n]);
    let address = |n| digest(&[n; 20]);
    let counts = || word_stream(&[1, 0]);
    let map = |k, v, n| branch([(0, k), (1, v), (2, n)]);
    let books = branch([(0, spot[0].value.clone()), (1, counts())]);
    let params = branch([
        (
            0,
            map(
                word(18),
                branch([(0, word_stream(&[19, 20])), (1, word(2))]),
                counts(),
            ),
        ),
        (1, map(word(10), qty(14), counts())),
        (2, word_stream(&[21, 0])),
        (3, quantity_stream(&[22, 0])),
        (
            4,
            branch([(0, word_stream(&[23, 24])), (1, word_stream(&[2, 0]))]),
        ),
        (5, digest(&[1, 0])),
        (6, map(word(11), word(15), counts())),
        (7, map(word(12), word(16), counts())),
        (8, map(word(13), word(17), counts())),
    ]);
    let event = branch([(0, time_leaf(27, 28)), (1, address(25)), (2, word(26))]);
    let detail1 = branch([
        (0, bit(1)),
        (1, bit(0)),
        (2, word(32)),
        (3, branch([(0, word(1))])),
        (4, qty(33)),
        (5, word(34)),
        (6, branch([(0, qty(35)), (1, word(1))])),
    ]);
    let detail2 = branch([
        (0, bit(0)),
        (1, bit(1)),
        (2, word(45)),
        (3, branch([(0, word(0))])),
        (4, qty(46)),
        (5, word(47)),
        (6, branch([(1, word(0))])),
    ]);
    let big = branch([
        (0, address(42)),
        (1, detail1),
        (2, word(36)),
        (3, time_leaf(40, 41)),
        (4, qty(37)),
        (5, qty(38)),
        (6, word(39)),
    ]);
    let little = branch([
        (0, address(49)),
        (1, branch([(0, bit(1)), (1, qty(44))])),
        (2, detail2),
        (3, word(48)),
    ]);
    let positions = branch([
        (0, branch([(0, event), (1, counts())])),
        (1, map(address(29), map(word(31), big, word(1)), counts())),
        (
            2,
            map(address(30), map(word(43), little, word(1)), counts()),
        ),
    ]);
    let name = |c| digest(&[1, 0, 0, 0, 0, 0, 0, 0, c]);
    let strings = branch([
        (0, time_leaf(51, 52)),
        (1, name(b'a')),
        (2, name(b'b')),
        (3, branch([(0, name(b'd')), (1, word(1))])),
        (4, branch([(0, name(b'c')), (1, word(1))])),
    ]);
    let full = branch([
        (0, books),
        (1, params),
        (2, positions),
        (3, map(word(50), strings, counts())),
    ]);
    assert_eq!(captured(&report, 1), &branch([(0, full), (1, word(2))]));
    for i in 0..inputs.len() {
        let mut bad = inputs;
        bad[i].1 = &bad[i].1[..bad[i].1.len() - 1];
        assert!(
            with_buffers(&image, &bad)
                .slots()
                .nth(1)
                .unwrap()
                .capture
                .is_none(),
            "allocation {i}"
        );
    }
    for (idx, offset) in [
        (0, 72),
        (0, 144),
        (0, 216),
        (0, 288),
        (0, 368),
        (1, 144),
        (12, 42),
        (13, 58),
    ] {
        let mut bad = inputs;
        let mut buf = bad[idx].1.to_vec();
        buf[offset] = 3;
        bad[idx].1 = &buf;
        assert!(
            with_buffers(&image, &bad)
                .slots()
                .nth(1)
                .unwrap()
                .capture
                .is_none(),
            "allocation {idx}, byte {offset}"
        );
    }
    let mut no_option = names;
    set_descriptor(&mut no_option, 80, 1 << 63, u64::MAX, u64::MAX);
    let mut other = inputs;
    other[14].1 = &no_option;
    let without = with_buffers(&image, &other);
    assert_ne!(captured(&without, 1), captured(&report, 1));
    assert_eq!(captured(&without, 2), captured(&report, 2));
}

#[test]
fn bridge2_keeps_all_fifteen_children_and_zero_child_branches() {
    let mut image = compact_image();
    let b = &mut image[0xba0..0xd88];
    set_descriptor(b, 0, 1, 1, 2);
    set_descriptor(b, 24, 1, 1, 1);
    b[80..88].copy_from_slice(&3u64.to_le_bytes());
    b[88..96].copy_from_slice(&4u64.to_le_bytes());
    map_descriptor(b, 96, 2, 2, 1, 2);
    map_descriptor(b, 352, 1, 3, 0, 1);
    map_descriptor(b, 384, 2, 4, 0, 2);
    map_descriptor(b, 416, 1, 5, 0, 1);
    set_descriptor(b, 448, 5, 6, 7);
    put_clock(b, 472, 1970, 1, 8, 9);
    b[484] = 1;
    let mut queue = [0; 160];
    for (i, t) in [(0, 1u8), (1, 2u8)] {
        let v = &mut queue[80 * i..80 * (i + 1)];
        put_clock(v, 0, 1970, 1, 10 + t as u32, 13);
        set_descriptor(v, 16, 14, 15, 16);
        v[40..72].fill(17);
        v[72] = t;
    }
    let mut entry = [0; 104];
    set_descriptor(&mut entry, 0, 18, 19, 20);
    entry[24..56].fill(21);
    entry[56] = 5;
    entry[64..72].copy_from_slice(&22u64.to_le_bytes());
    put_clock(&mut entry, 72, 1970, 1, 23, 24);
    entry[84..104].fill(25);
    let mut accounts = [0; 112];
    for (i, t) in [(0, 0u8), (1, 1u8)] {
        let v = &mut accounts[56 * i..56 * (i + 1)];
        v[..20].fill(26 + t);
        set_descriptor(v, 24, 28, 29, 0);
    }
    put_clock(&mut accounts, 40, 1970, 1, 30, 31);
    let mut timed = [32; 48];
    timed[..8].copy_from_slice(&33u64.to_le_bytes());
    put_clock(&mut timed, 32, 1970, 1, 34, 35);
    let inputs: [(u64, &[u8]); 5] = [
        (1, b"x"),
        (2, &queue),
        (3, &entry),
        (4, &accounts),
        (5, &timed),
    ];
    let report = with_buffers(&image, &inputs);
    let word = |n| word_stream(&[n]);
    let one = |value| branch([(0, value)]);
    let map = |key, value, n| branch([(0, key), (1, value), (2, word(n))]);
    let header = branch([(0, word(3)), (1, word(4)), (2, digest(&[]))]);
    let empty = || branch([(2, word(0))]);
    let first = branch([
        (0, digest(&[1, 0, 0, 0, 0, 0, 0, 0, b'x'])),
        (1, header),
        (2, empty()),
    ]);
    let tracker = || branch([(0, word(0)), (1, branch([])), (2, empty())]);
    let key = branch([
        (0, word(18)),
        (1, word(19)),
        (2, one(word(5))),
        (3, word(20)),
        (4, digest(&[21; 32])),
    ]);
    let value = branch([
        (0, digest(&[25; 20])),
        (1, word(22)),
        (2, time_leaf(23, 24)),
    ]);
    let queued = branch([
        (0, word_stream(&[14, 14])),
        (1, word_stream(&[15, 15])),
        (2, one(word_stream(&[2, 1]))),
        (3, word_stream(&[16, 16])),
        (4, digest(&[17; 64])),
    ]);
    let sequence = branch([
        (0, branch([(0, times(&[(12, 13), (11, 13)])), (1, queued)])),
        (1, word(2)),
    ]);
    let clocks = branch([(0, time_leaf(30, 31)), (1, word_stream(&[1, 0]))]);
    let balances = branch([
        (0, clocks),
        (1, word_stream(&[28, 28])),
        (2, word_stream(&[29, 29])),
    ]);
    let pair = branch([(0, digest(&[32; 20])), (1, word(33))]);
    let expected = branch([
        (0, first),
        (1, map(key, value, 1)),
        (2, sequence),
        (3, word(5)),
        (4, map(digest(&[[26; 20], [27; 20]].concat()), balances, 2)),
        (5, branch([(0, time_leaf(8, 9)), (1, word(1))])),
        (6, tracker()),
        (7, tracker()),
        (8, map(pair, time_leaf(34, 35), 1)),
        (9, tracker()),
        (10, tracker()),
        (11, quantity_stream(&[6])),
        (12, word(7)),
        (13, digest(&[1])),
        (
            14,
            branch([
                (0, quantity_stream(&[1])),
                (1, quantity_stream(&[2])),
                (2, word(1)),
            ]),
        ),
    ]);
    assert_eq!(captured(&report, 8), &expected);
    for i in 0..inputs.len() {
        let mut bad = inputs;
        bad[i].1 = &bad[i].1[..bad[i].1.len() - 1];
        assert!(
            with_buffers(&image, &bad)
                .slots()
                .nth(8)
                .unwrap()
                .capture
                .is_none()
        );
    }
    for tag in 0..=6 {
        let mut changed = entry;
        changed[56] = tag;
        let mut data = inputs;
        data[2].1 = &changed;
        assert_eq!(
            with_buffers(&image, &data)
                .slots()
                .nth(8)
                .unwrap()
                .capture
                .is_some(),
            tag < 6
        );
    }
    image[0xba0] = 0;
    let absent = with_buffers(&image, &inputs);
    let ReductionNode::Nested(children) = captured(&absent, 8) else {
        panic!()
    };
    assert_eq!(children[14].value, branch([(2, word(0))]));
    image[0xba0] = 3;
    assert!(
        with_buffers(&image, &inputs)
            .slots()
            .nth(8)
            .unwrap()
            .capture
            .is_none()
    );
}

#[test]
fn bridge2_populated_trackers_keep_unit_keys_and_raw_record_columns_distinct() {
    let word = |n| word_stream(&[n]);
    let unit = || digest(&[]);
    let map = |key, value| branch([(0, key), (1, value), (2, word(1))]);
    let pair = |k, x| branch([(0, digest(&[k; 20])), (1, word(x))]);
    let record = || {
        branch([
            (0, digest(&[16; 32])),
            (1, digest(&[17; 32])),
            (2, digest(&[1])),
        ])
    };
    for (idx, at, width, key, marker, inner) in [
        (0, 24, 136, 64, 64, 104),
        (6, 128, 104, 32, 32, 72),
        (7, 184, 104, 32, 64, 32),
        (9, 240, 48, 8, 40, 8),
        (10, 296, 48, 8, 40, 8),
    ] {
        let mut image = compact_image();
        map_descriptor(&mut image, 0xba0 + at + 24, 1, 1, 0, 1);
        let mut outer = vec![0; width];
        outer[..8].copy_from_slice(&3u64.to_le_bytes());
        if key == 32 {
            outer[8..28].fill(4);
        }
        if key == 64 {
            outer[56] = 5;
        }
        if idx == 0 || idx == 6 {
            outer[marker + 8..marker + 16].copy_from_slice(&5u64.to_le_bytes());
            outer[marker + 16..marker + 36].fill(6);
        } else if idx == 7 {
            outer[marker + 1..marker + 33].fill(7);
        }
        map_descriptor(&mut outer, inner, 1, 2, 0, 1);
        let off = if idx < 9 { 32 } else { 0 };
        let mut nested = vec![0; off + 64];
        if idx == 7 {
            nested[..32].fill(8);
        } else if off != 0 {
            nested[..8].copy_from_slice(&9u64.to_le_bytes());
            nested[8..28].fill(10);
        }
        map_descriptor(&mut nested, off, 1, 3, 0, 1);
        map_descriptor(&mut nested, off + 32, 1, 4, 0, 1);
        let mut a = [15; 104];
        a[32..64].fill(16);
        a[64..96].fill(17);
        a[96] = 1;
        let has_records = idx == 6 || idx == 9;
        let right = if has_records { &a[32..] } else { &a[..20] };
        let buffers: [(u64, &[u8]); 4] = [(1, &outer), (2, &nested), (3, &a), (4, right)];
        let report = with_buffers(&image, &buffers);
        let ReductionNode::Nested(children) = captured(&report, 8) else {
            panic!()
        };
        let ReductionNode::Nested(header) = &children[idx].value else {
            panic!()
        };
        let outer_key = match idx {
            0 => branch([
                (0, word(3)),
                (1, word(0)),
                (2, branch([(0, word(5))])),
                (3, word(0)),
                (4, digest(&[0; 32])),
            ]),
            6 | 7 => pair(4, 3),
            _ => word(3),
        };
        let inner_key = match idx {
            0 | 6 => pair(10, 9),
            7 => digest(&[8; 32]),
            _ => unit(),
        };
        let first = map(
            digest(&[15; 32]),
            if has_records { record() } else { unit() },
        );
        let second = match idx {
            0 => map(digest(&[15; 20]), unit()),
            6 | 9 => map(unit(), record()),
            _ => map(unit(), unit()),
        };
        let collections = map(inner_key, branch([(0, first), (1, second)]));
        let payload = match idx {
            0 | 6 => pair(6, 5),
            7 => digest(&[7; 32]),
            _ => unit(),
        };
        let first_tag = branch([(0, payload), (1, word(0))]);
        assert_eq!(
            header[2].value,
            map(
                outer_key.clone(),
                branch([(0, first_tag), (1, collections.clone())])
            ),
            "tracker {idx}"
        );
        let mut other = outer.clone();
        other[marker] = 1;
        let mut data = buffers;
        data[0].1 = &other;
        let updated = with_buffers(&image, &data);
        let ReductionNode::Nested(children) = captured(&updated, 8) else {
            panic!()
        };
        let ReductionNode::Nested(header) = &children[idx].value else {
            panic!()
        };
        let second_tag = branch([(1, word(1))]);
        assert_eq!(
            header[2].value,
            map(outer_key, branch([(0, second_tag), (1, collections)]))
        );
        let mut short = buffers;
        short[1].1 = &nested[..nested.len() - 1];
        assert!(
            with_buffers(&image, &short)
                .slots()
                .nth(8)
                .unwrap()
                .capture
                .is_none()
        );
        let mut bad = outer.clone();
        bad[marker] = 2;
        let mut corrupt = buffers;
        corrupt[0].1 = &bad;
        assert!(
            with_buffers(&image, &corrupt)
                .slots()
                .nth(8)
                .unwrap()
                .capture
                .is_none()
        );
    }
}

#[test]
fn c_staking_keeps_twenty_six_positions_and_historical_sets_distinct() {
    let mut image = compact_image();
    let b = &mut image[0xd88..0x10e8];
    b[0] = 1;
    b[8] = 2;
    map_descriptor(b, 16, 1, 1, 0, 1);
    set_descriptor(b, 48, 2, 0, 1);
    map_descriptor(b, 72, 2, 3, 1, 2);
    set_descriptor(b, 104, 3, 4, 5);
    set_descriptor(b, 128, 6, 1, 7);
    map_descriptor(b, 336, 1, 4, 0, 1);
    b[368] = 8;
    b[376] = 9;
    set_descriptor(b, 384, 5, 0, 1);
    b[408] = 10;
    b[416] = 11;
    for (at, id) in [(424, 6), (456, 7), (488, 8), (520, 9), (648, 10)] {
        map_descriptor(b, at, 1, id, 0, 1);
    }
    map_descriptor(b, 552, 2, 11, 0, 2);
    set_descriptor(b, 680, 12, 13, 14);
    set_descriptor(b, 704, 15, 16, 17);
    set_descriptor(b, 728, 12, 0, 1);
    set_descriptor(b, 752, 13, 0, 1);
    b[776] = 18;
    set_descriptor(b, 784, 14, 0, 1);
    set_descriptor(b, 808, 15, 1, 3);
    b[832] = 19;
    b[840] = 20;
    put_clock(b, 848, 1970, 1, 21, 22);
    b[860] = 1;

    let mut amounts = [23; 40];
    amounts[24..].fill(0);
    amounts[24] = 24;
    amounts[32] = 25;
    let mut snapshots = [0; 160];
    snapshots[0] = 26;
    snapshots[8] = 1;
    snapshots[16] = 27;
    snapshots[80] = 28;
    set_descriptor(&mut snapshots, 56, 18, 0, 1);
    let mut other = [0; 32];
    other[0] = 29;
    set_descriptor(&mut other, 8, 19, 0, 1);
    let mut first = [30; 32];
    let mut second = [31; 32];
    put_clock(&mut first, 20, 1970, 1, 32, 33);
    put_clock(&mut second, 20, 1970, 1, 34, 35);
    let mut transfer = [36; 56];
    transfer[24..32].copy_from_slice(&37u64.to_le_bytes());
    transfer[32..52].fill(38);
    let mut amount = [39; 32];
    amount[24..].copy_from_slice(&40u64.to_le_bytes());
    let mut event = [41; 48];
    put_clock(&mut event, 20, 1970, 1, 42, 43);
    put_clock(&mut event, 32, 1970, 1, 44, 45);
    event[44] = 1;
    let mut dated = [0; 96];
    dated[..20].fill(46);
    dated[24] = 47;
    dated[48..68].fill(48);
    dated[72] = 49;
    put_clock(&mut dated, 80, 1970, 1, 50, 51);
    let sets = [52, 53, 54, 55, 56, 57, 58].map(|key| set_node(0, 0, &[key], &[]));
    let integer = |key, edge, parent| {
        let mut node = [0u8; 56];
        node[0] = parent;
        node[8] = key;
        node[52] = edge;
        node[54] = 1;
        node
    };
    let root = [
        &integer(60, 0, 0)[..],
        &16u64.to_le_bytes(),
        &17u64.to_le_bytes(),
    ]
    .concat();
    let left = integer(59, 0, 15);
    let right = integer(61, 1, 15);
    let inputs: [(u64, &[u8]); 19] = [
        (1, &amounts),
        (2, &sets[0]),
        (3, &snapshots),
        (4, &other),
        (5, &sets[1]),
        (6, &first),
        (7, &second),
        (8, &transfer),
        (9, &amount),
        (10, &event),
        (11, &dated),
        (12, &sets[2]),
        (13, &sets[3]),
        (14, &sets[4]),
        (15, &root),
        (16, &left),
        (17, &right),
        (18, &sets[5]),
        (19, &sets[6]),
    ];
    let w = |v| word_stream(&[v]);
    let a = |n| digest(&[n; 20]);
    let q = |n| quantity_stream(&[n]);
    let pair = |x, y| branch([(0, w(x)), (1, w(y))]);
    let set = |n| branch([(0, a(n)), (1, w(1))]);
    let map = |k, v| branch([(0, k), (1, v), (2, w(1))]);
    let empty = || branch([(2, w(0))]);
    let old = branch([
        (0, branch([(0, w(27)), (1, word_stream(&[0, 1]))])),
        (1, branch([(2, word_stream(&[0, 0]))])),
        (2, branch([(0, a(57)), (1, word_stream(&[0, 1]))])),
    ]);
    let history = branch([
        (0, w(3)),
        (
            1,
            branch([(0, word_stream(&[28, 26])), (1, old), (2, w(2))]),
        ),
    ]);
    let current = branch([
        (0, pair(2, 1)),
        (1, map(a(23), branch([(0, q(24)), (1, q(25))]))),
        (2, set(52)),
    ]);
    let past = branch([(0, w(8)), (1, map(w(29), set(58)))]);
    let dated_values = branch([
        (0, quantity_stream(&[47, 49])),
        (
            1,
            branch([(0, time_leaf(50, 51)), (1, word_stream(&[0, 1]))]),
        ),
    ]);
    let events = branch([
        (0, time_leaf(42, 43)),
        (1, time_leaf(44, 45)),
        (2, digest(&[1])),
    ]);
    let integers = branch([
        (0, digest(&[59, 0, 0, 0, 60, 0, 0, 0, 61, 0, 0, 0])),
        (1, word_stream(&[0, 0, 0])),
    ]);
    let expected = branch([
        (
            0,
            branch([(0, history), (1, current), (2, w(4)), (3, w(5)), (4, w(6))]),
        ),
        (1, set(54)),
        (2, digest(&[1])),
        (3, set(55)),
        (4, empty()),
        (5, branch([(0, empty()), (1, empty())])),
        (6, empty()),
        (7, pair(13, 12)),
        (
            8,
            branch([(0, past), (1, set(53)), (2, w(9)), (3, w(10)), (4, w(11))]),
        ),
        (9, branch([(0, w(0)), (1, branch([])), (2, empty())])),
        (10, map(a(30), time_leaf(32, 33))),
        (11, map(a(31), time_leaf(34, 35))),
        (12, map(a(36), branch([(0, a(38)), (1, w(37))]))),
        (13, branch([(0, q(7)), (1, w(1))])),
        (14, pair(15, 14)),
        (15, map(a(39), q(40))),
        (16, pair(17, 16)),
        (
            17,
            branch([
                (0, digest(&[&[46; 20][..], &[48; 20]].concat())),
                (1, dated_values),
                (2, w(2)),
            ]),
        ),
        (18, branch([(0, empty()), (1, empty())])),
        (19, q(18)),
        (20, set(56)),
        (21, branch([(0, integers), (1, w(3))])),
        (22, map(a(41), events)),
        (23, time_leaf(21, 22)),
        (24, w(19)),
        (25, w(20)),
    ]);
    assert_eq!(captured(&with_buffers(&image, &inputs), 10), &expected);
    for i in 0..inputs.len() {
        let mut truncated = inputs;
        truncated[i].1 = &inputs[i].1[..inputs[i].1.len() - 1];
        assert!(
            with_buffers(&image, &truncated)
                .slots()
                .nth(10)
                .unwrap()
                .capture
                .is_none(),
            "id {}",
            i + 1
        );
    }
    for (at, bad) in [(0, 2), (136, 2), (72, 1), (808, 1), (824, 4), (48, 12)] {
        let mut invalid = image.clone();
        invalid[0xd88 + at] = bad;
        assert!(
            with_buffers(&invalid, &inputs)
                .slots()
                .nth(10)
                .unwrap()
                .capture
                .is_none(),
            "offset {at}"
        );
    }
}

#[test]
fn c_staking_follows_each_nested_map_and_both_variant_tables() {
    let mut image = compact_image();
    let b = &mut image[0xd88..0x10e8];
    for (at, id) in [
        (208, 1),
        (240, 2),
        (272, 3),
        (304, 4),
        (176, 5),
        (584, 6),
        (616, 7),
    ] {
        map_descriptor(b, at, 1, id, 0, 1);
    }
    let mut row = [0; 112];
    row[..20].fill(1);
    set_descriptor(&mut row, 24, 1, 8, 1);
    set_descriptor(&mut row, 48, 2, 9, 2);
    row[72] = 2;
    row[80..84].copy_from_slice(&3u32.to_le_bytes());
    row[84..104].fill(4);
    row[104] = 1;
    let mut left = [5; 56];
    map_descriptor(&mut left, 24, 1, 10, 0, 1);
    let mut left_value = [6; 48];
    left_value[24..32].copy_from_slice(&7u64.to_le_bytes());
    put_clock(&mut left_value, 32, 1970, 1, 8, 9);
    let mut right = [10; 64];
    map_descriptor(&mut right, 24, 1, 11, 0, 1);
    right[56..].copy_from_slice(&11u64.to_le_bytes());
    let mut right_value = [12; 48];
    set_descriptor(&mut right_value, 24, 13, 14, 15);
    let mut hashes = [0; 160];
    hashes[..32].fill(16);
    map_descriptor(&mut hashes, 80, 1, 12, 0, 1);
    hashes[112] = 17;
    put_clock(&mut hashes, 120, 1970, 1, 18, 19);
    hashes[132..152].fill(20);
    let mut hashed = [21; 40];
    hashed[24..32].copy_from_slice(&22u64.to_le_bytes());
    let mut tracker = [23; 64];
    map_descriptor(&mut tracker, 24, 1, 13, 0, 1);
    let mut members = [0; 64];
    map_descriptor(&mut members, 0, 1, 14, 0, 1);
    map_descriptor(&mut members, 32, 1, 15, 0, 1);
    let mut address_time = [24; 32];
    put_clock(&mut address_time, 20, 1970, 1, 25, 26);
    let mut timestamp = [0; 12];
    put_clock(&mut timestamp, 0, 1970, 1, 27, 28);
    let mut timed = [0; 40];
    put_clock(&mut timed, 0, 1970, 1, 29, 30);
    set_descriptor(&mut timed, 16, 1, 16, 1);
    let mut item = [31; 32];
    item[..8].copy_from_slice(&32u64.to_le_bytes());
    let mut pair = [33; 40];
    pair[24..32].copy_from_slice(&34u64.to_le_bytes());
    pair[32..].copy_from_slice(&35u64.to_le_bytes());
    let w = |v| word_stream(&[v]);
    let a = |n| digest(&[n; 20]);
    let q = |n| quantity_stream(&[n]);
    let map = |k, v| branch([(0, k), (1, v), (2, w(1))]);
    let one = |n| branch([(0, w(n))]);
    let unit = || digest(&[]);
    for i in 0..=4u8 {
        hashes[152] = i;
        hashed[32] = i % 3;
        tracker[56] = i % 2;
        let inputs: [(u64, &[u8]); 16] = [
            (1, &row),
            (2, &left),
            (3, &right),
            (4, &hashes),
            (5, &tracker),
            (6, &timed),
            (7, &pair),
            (8, b"A"),
            (9, b"ab"),
            (10, &left_value),
            (11, &right_value),
            (12, &hashed),
            (13, &members),
            (14, &address_time),
            (15, &timestamp),
            (16, &item),
        ];
        let report = with_buffers(&image, &inputs);
        if i == 4 {
            assert!(report.slots().nth(10).unwrap().capture.is_none());
            break;
        }
        let ReductionNode::Nested(children) = captured(&report, 10) else {
            panic!()
        };
        let first = branch([(0, digest(&3u32.to_le_bytes())), (1, w(0))]);
        let entry = branch([
            (0, first),
            (1, digest(&[1, 0, 0, 0, 0, 0, 0, 0, b'A'])),
            (2, digest(&[2, 0, 0, 0, 0, 0, 0, 0, b'a', b'b'])),
            (3, digest(&[1])),
            (4, w(2)),
            (5, a(4)),
        ]);
        assert_eq!(children[4].value, map(a(1), entry));
        let first = map(a(5), map(a(6), branch([(0, time_leaf(8, 9)), (1, q(7))])));
        let inner = map(a(12), branch([(0, q(13)), (1, q(14)), (2, w(15))]));
        let second = map(a(10), branch([(0, q(11)), (1, inner)]));
        assert_eq!(children[5].value, branch([(0, first), (1, second)]));
        let nested = map(a(21), branch([(0, one((i % 3) as u64)), (1, w(22))]));
        let record = branch([
            (0, w(0)),
            (1, w(0)),
            (2, time_leaf(18, 19)),
            (3, nested),
            (4, a(20)),
            (5, w(17)),
            (6, one(i as u64)),
        ]);
        assert_eq!(children[6].value, map(digest(&[16; 32]), record));
        let kind = if i % 2 == 0 {
            branch([(0, unit()), (1, w(0))])
        } else {
            branch([(1, w(1))])
        };
        let values = branch([
            (0, map(a(24), time_leaf(25, 26))),
            (1, map(unit(), time_leaf(27, 28))),
        ]);
        let tracker_fields = branch([(0, kind), (1, map(unit(), values))]);
        assert_eq!(
            children[9].value,
            branch([(0, w(0)), (1, branch([])), (2, map(a(23), tracker_fields))])
        );
        let vector = branch([(0, branch([(0, a(31)), (1, q(32))])), (1, w(1))]);
        assert_eq!(
            children[18].value,
            branch([
                (0, map(time_leaf(29, 30), vector)),
                (1, map(a(33), branch([(0, q(34)), (1, w(35))])))
            ])
        );
        let mut bad_hashed = hashed;
        bad_hashed[32] = 3;
        let mut bad_tracker = tracker;
        bad_tracker[56] = 2;
        for (index, invalid) in [
            (11, &bad_hashed[..]),
            (4, &bad_tracker[..]),
            (7, &[0xff][..]),
            (15, &item[..31]),
        ] {
            let mut bad = inputs;
            bad[index].1 = invalid;
            assert!(
                with_buffers(&image, &bad)
                    .slots()
                    .nth(10)
                    .unwrap()
                    .capture
                    .is_none()
            );
        }
    }
}
