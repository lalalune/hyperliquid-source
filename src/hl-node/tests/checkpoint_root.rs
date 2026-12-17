use global_constants::ChainName;
use hl_node::checkpoint_root::{Node115RootReport, RootInputSource};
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
    assert!(slots[0].capture.is_none());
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
        assert_eq!(report.missing_slots().count(), 29);
        assert_eq!(
            report
                .slots()
                .filter(|s| s.capture.is_some())
                .map(|s| s.index)
                .collect::<Vec<_>>(),
            [
                4, 5, 11, 12, 13, 14, 15, 16, 17, 20, 23, 24, 25, 26, 27, 28, 29, 30, 33, 37, 38,
                42, 43, 45, 46, 47, 50, 51, 54, 55
            ]
        );
        let text = report.to_string();
        assert!(text.contains("missing 29/59 slots"));
        assert!(text.contains("[34] user_to_evm_state"));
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
