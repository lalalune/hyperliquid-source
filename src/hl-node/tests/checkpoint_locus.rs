//! Root slot 0 (Locus) children read from a compact Exchange image.
//! Expected Context leaves are derived from the pinned capture table, not
//! from the offsets in the implementation.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, blake3_hash, signature_tracker::PackedDateTime,
};
use std::collections::BTreeMap;

const CAPTURES: &str = include_str!(
    "../../../research/work-items/RE-009-node115-locus-context-root-captures/captures.tsv"
);

const HEIGHT: u64 = 41;

fn compact_image() -> Vec<u8> {
    let mut bytes = vec![0; 0x42c8];
    bytes[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    bytes
}

fn report(image: &[u8]) -> Node115RootReport {
    Node115RootReport::from_compact_exchange(image, HEIGHT).unwrap()
}

fn child(report: &Node115RootReport, index: usize) -> Option<ReductionNode> {
    report.locus_children().nth(index).unwrap().capture.cloned()
}

fn leaf(bytes: &[u8]) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(bytes))
}

fn branch(rows: impl IntoIterator<Item = (u64, ReductionNode)>) -> ReductionNode {
    ReductionNode::Nested(
        rows.into_iter()
            .map(|(index, value)| ReductionRow { index, value })
            .collect(),
    )
}

/// (path, key, offset, visitor) rows of the pinned table.
fn table(prefix: &str) -> Vec<(String, String, usize, u64)> {
    CAPTURES
        .lines()
        .skip(1)
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|cols| {
            cols[0]
                .strip_prefix(prefix)
                .is_some_and(|rest| !rest.contains('.'))
        })
        .map(|cols| {
            let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
            (
                cols[0].to_owned(),
                cols[1].to_owned(),
                hex(cols[2]) as usize,
                hex(cols[4]),
            )
        })
        .collect()
}

/// Seconds since the epoch for the dates written by `put_clock`.
fn epoch_seconds(year: i32, day: i32, seconds: u32) -> Option<i64> {
    let base = match (year, day) {
        (1970, 1) => 0,
        (2000, 60) => 951_782_400, // 2000-02-29
        (1969, 365) => -86_400,
        _ => return None,
    };
    Some(base + i64::from(seconds))
}

fn put_clock(image: &mut [u8], offset: usize, year: i32, day: i32, seconds: u32, fraction: u32) {
    // The low flag nibble is ignored by the visitor; set it to prove that.
    let date = (year << 13) | (day << 4) | 0xf;
    image[offset..offset + 4].copy_from_slice(&date.to_le_bytes());
    image[offset + 4..offset + 8].copy_from_slice(&seconds.to_le_bytes());
    image[offset + 8..offset + 12].copy_from_slice(&fraction.to_le_bytes());
}

const CLOCKS: [(i32, i32, u32, u32); 2] = [(2000, 60, 86_399, 0x8000_0001), (1969, 365, 1, 7)];

/// Context children from the table's visitor classes and offsets.
fn expected_context(image: &[u8]) -> ReductionNode {
    let rows = table("0.0.");
    assert_eq!(rows.len(), 13);
    branch(rows.iter().enumerate().map(|(i, (path, _, at, visitor))| {
        assert_eq!(path, &format!("0.0.{i}"));
        let at = *at;
        let value = match visitor {
            // Qword leaf writer and the two thunks into it.
            0x14199b0 | 0x457d610 | 0x4303720 => leaf(&image[at..at + 8]),
            0x1419d40 => leaf(&image[at..at + 1]),
            0x4306e30 => branch([
                (0, leaf(&image[at..at + 8])),
                (1, leaf(&image[at + 8..at + 16])),
            ]),
            0x45146f0 => match image[at] {
                1 => branch([
                    (0, leaf(&image[at + 8..at + 16])),
                    (1, leaf(&1u64.to_le_bytes())),
                ]),
                _ => branch([(1, leaf(&0u64.to_le_bytes()))]),
            },
            0x3d5e950 => {
                let raw = |o: usize| u32::from_le_bytes(image[at + o..at + o + 4].try_into().unwrap());
                let (date, seconds, fraction) = (raw(0) as i32, raw(4), raw(8));
                let unix = match epoch_seconds(date >> 13, (date >> 4) & 0x1ff, seconds) {
                    Some(unix) => unix,
                    // Raw words outside the independent calendar table use
                    // the shared, separately validated slot 15 projection.
                    None => {
                        let time = PackedDateTime { date, secs: seconds, frac: fraction };
                        i64::from_le_bytes(time.leaf_bytes()[..8].try_into().unwrap())
                    }
                };
                let mut bytes = unix.to_le_bytes().to_vec();
                bytes.extend_from_slice(&fraction.to_le_bytes());
                leaf(&bytes)
            }
            other => panic!("unmapped Context visitor {other:#x}"),
        };
        (i as u64, value)
    }))
}

/// Distinct, non-palindromic values in every Context input.
fn populated_image() -> Vec<u8> {
    let mut image = compact_image();
    for (i, (_, key, at, visitor)) in table("0.0.").into_iter().enumerate() {
        let value = 0x0102_0304_0506_0700 ^ ((i as u64 + 1) << 56) ^ (i as u64 * 0x1111);
        match (key.as_str(), visitor) {
            ("height", _) => {}
            ("tx_index", _) => {
                image[at..at + 8].copy_from_slice(&1u64.to_le_bytes());
                image[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
            }
            ("use_system_nonce", _) => image[at] = 1,
            ("hardfork", _) => {
                image[at..at + 8].copy_from_slice(&value.to_le_bytes());
                image[at + 8..at + 16].copy_from_slice(&(!value).to_le_bytes());
            }
            (_, 0x3d5e950) => {}
            _ => image[at..at + 8].copy_from_slice(&value.to_le_bytes()),
        }
    }
    let times: Vec<_> = table("0.0.")
        .into_iter()
        .filter(|row| row.3 == 0x3d5e950)
        .map(|row| row.2)
        .collect();
    assert_eq!(times, [0x60, 0x6c]);
    for (&at, &(year, day, seconds, fraction)) in times.iter().zip(&CLOCKS) {
        put_clock(&mut image, at, year, day, seconds, fraction);
    }
    image
}

#[test]
fn locus_children_follow_the_pinned_group_order() {
    let report = report(&compact_image());
    let names: Vec<_> = report.locus_children().map(|c| c.field).collect();
    let pinned: Vec<_> = table("0.").into_iter().map(|row| row.1).collect();
    assert_eq!(names, pinned);
    assert_eq!(names.len(), 16);
}

#[test]
fn zero_image_supplies_six_children_and_slot_zero_stays_missing() {
    let report = report(&compact_image());
    let known: Vec<_> = report
        .locus_children()
        .filter(|c| c.capture.is_some())
        .map(|c| c.index)
        .collect();
    assert_eq!(known, [0, 5, 6, 9, 13, 14]);
    let missing: Vec<_> = report.missing_locus_children().map(|c| c.field).collect();
    assert_eq!(
        missing,
        ["cls", "scl", "ftr", "ust", "uaR", "blp", "ctr", "uac", "vlt", "msc"]
    );
    assert!(report.slots().next().unwrap().capture.is_none());
    assert!(report.compute_state_root().is_err());
    let text = report.to_string();
    assert!(text.contains("missing 2/59 slots [0] locus [31] hyper_evm"));
    assert!(text.ends_with(
        "; locus missing 10/16 children [0.1] cls [0.2] scl [0.3] ftr [0.4] ust \
         [0.7] uaR [0.8] blp [0.10] ctr [0.11] uac [0.12] vlt [0.15] msc"
    ));
    // Zero Context: absent tx_index keeps only child 1, hashing LE64 zero.
    assert_eq!(child(&report, 0), Some(expected_context(&compact_image())));
}

#[test]
fn context_hashes_each_input_at_its_pinned_offset() {
    let image = populated_image();
    for (at, &(year, day, seconds, _)) in [0x60usize, 0x6c].iter().zip(&CLOCKS) {
        let date = i32::from_le_bytes(image[*at..*at + 4].try_into().unwrap());
        assert!(epoch_seconds(date >> 13, (date >> 4) & 0x1ff, seconds).is_some());
        assert_eq!((date >> 13, (date >> 4) & 0x1ff), (year, day));
    }
    let report = report(&image);
    let context = child(&report, 0).unwrap();
    assert_eq!(context, expected_context(&image));
    let ReductionNode::Nested(rows) = &context else {
        panic!("Context is a branch")
    };
    assert_eq!(rows.len(), 13);
    // A one-byte change in one input changes only that Context child.
    for (i, (_, key, at, visitor)) in table("0.0.").into_iter().enumerate() {
        if key == "height" {
            continue; // the restore admission pins the height
        }
        let byte = match (key.as_str(), visitor) {
            ("tx_index", _) => at + 8,
            ("use_system_nonce", _) => {
                // Only 0 and 1 are bool values; flip the value.
                let mut mutated = image.clone();
                mutated[at] = 0;
                let after = child(&self::report(&mutated), 0).unwrap();
                assert_changes_only(&context, &after, i);
                continue;
            }
            ("hardfork", _) => at + 15,
            (_, 0x3d5e950) => at + 9,
            _ => at + 7,
        };
        let mut mutated = image.clone();
        mutated[byte] ^= 0x5a;
        let after = child(&self::report(&mutated), 0).unwrap();
        assert_changes_only(&context, &after, i);
    }
}

fn assert_changes_only(before: &ReductionNode, after: &ReductionNode, index: usize) {
    let (ReductionNode::Nested(a), ReductionNode::Nested(b)) = (before, after) else {
        panic!("Context is a branch")
    };
    let changed: Vec<_> = a
        .iter()
        .zip(b)
        .filter(|(x, y)| x != y)
        .map(|(x, _)| x.index)
        .collect();
    assert_eq!(changed, [index as u64]);
}

#[test]
fn tx_index_tests_only_the_low_tag_dword_and_keeps_zero_distinct_from_absent() {
    let mut image = compact_image();
    let absent = child(&report(&image), 0).unwrap();
    image[..8].copy_from_slice(&1u64.to_le_bytes());
    let zero = child(&report(&image), 0).unwrap();
    assert_ne!(absent, zero);
    let ReductionNode::Nested(rows) = &zero else {
        panic!()
    };
    assert_eq!(
        rows[3].value,
        branch([
            (0, leaf(&0u64.to_le_bytes())),
            (1, leaf(&1u64.to_le_bytes()))
        ])
    );
    let ReductionNode::Nested(rows) = &absent else {
        panic!()
    };
    assert_eq!(rows[3].value, branch([(1, leaf(&0u64.to_le_bytes()))]));
    // An absent index ignores the payload word.
    image[..8].copy_from_slice(&0u64.to_le_bytes());
    image[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(child(&report(&image), 0).unwrap(), absent);
    // The upper tag dword is not read.
    image[..8].copy_from_slice(&(1u64 | 7 << 32).to_le_bytes());
    image[8..16].fill(0);
    assert_eq!(child(&report(&image), 0).unwrap(), zero);
}

#[test]
fn invalid_context_values_leave_only_the_context_child_unknown() {
    let base = report(&compact_image());
    for (at, value) in [(0usize, 2u8), (0, 0xff), (0x78, 2), (0x78, 0xff)] {
        let mut image = compact_image();
        image[at] = value;
        let report = report(&image);
        assert!(child(&report, 0).is_none(), "{at:#x}={value}");
        for i in 1..16 {
            assert_eq!(child(&report, i), child(&base, i));
        }
        assert!(report.to_string().contains("[0.0] ctx"));
    }
}

#[test]
fn hardfork_version_precedes_round() {
    let mut image = compact_image();
    image[0x18..0x20].copy_from_slice(&5u64.to_le_bytes());
    image[0x20..0x28].copy_from_slice(&9u64.to_le_bytes());
    let first = child(&report(&image), 0).unwrap();
    image[0x18..0x20].copy_from_slice(&9u64.to_le_bytes());
    image[0x20..0x28].copy_from_slice(&5u64.to_le_bytes());
    let swapped = child(&report(&image), 0).unwrap();
    let (ReductionNode::Nested(a), ReductionNode::Nested(b)) = (&first, &swapped) else {
        panic!()
    };
    assert_eq!(
        a[1].value,
        branch([
            (0, leaf(&5u64.to_le_bytes())),
            (1, leaf(&9u64.to_le_bytes()))
        ])
    );
    assert_ne!(a[1].value, b[1].value);
}

#[test]
fn locus_scalars_use_their_own_widths() {
    let mut image = compact_image();
    image[0xb9a] = 3; // chn Mainnet
    image[0xb98] = 1; // pdl
    image[0xb99] = 2; // hcm enabled
    image[0xb90..0xb98].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    let report = report(&image);
    assert_eq!(child(&report, 5), Some(leaf(&[3])));
    assert_eq!(child(&report, 6), Some(leaf(&[1])));
    assert_eq!(
        child(&report, 13),
        Some(branch([(0, leaf(&2u64.to_le_bytes()))]))
    );
    assert_eq!(
        child(&report, 14),
        Some(leaf(&0x1122_3344_5566_7788u64.to_le_bytes()))
    );
    // pmu is a word of its own; the Context is unaffected by Locus scalars.
    assert_eq!(child(&report, 0), Some(expected_context(&compact_image())));
    // The scalar reader admits the four together; an invalid tag removes
    // all four and leaves the other children.
    image[0xb9a] = 4;
    let report = self::report(&image);
    for i in [5, 6, 13, 14] {
        assert!(child(&report, i).is_none());
    }
    assert!(child(&report, 0).is_some() && child(&report, 9).is_some());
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

fn set_qus(image: &mut [u8], root: u64, height: u64, count: u64) {
    let at = table("0.")[9].2;
    assert_eq!(at, 0xb78);
    for (i, value) in [root, height, count].into_iter().enumerate() {
        image[at + 8 * i..at + 8 * i + 8].copy_from_slice(&value.to_le_bytes());
    }
}

#[test]
fn qus_streams_members_in_tree_order_and_hashes_the_count_separately() {
    let mut image = compact_image();
    // Empty: count only, no member leaf (not a hash of empty bytes).
    assert_eq!(
        child(&report(&image), 9),
        Some(branch([(1, leaf(&0u64.to_le_bytes()))]))
    );
    let parent = set_node(0, 0, &[6], &[2, 3]);
    let left = set_node(1, 0, &[1, 2, 3, 4, 5], &[]);
    let right = set_node(1, 1, &[7, 8, 9, 10, 11], &[]);
    let nodes = BTreeMap::from([
        (1, parent.as_slice()),
        (2, left.as_slice()),
        (3, right.as_slice()),
    ]);
    set_qus(&mut image, 1, 1, 11);
    let full =
        Node115RootReport::from_compact_exchange_with_address_nodes(&image, HEIGHT, &nodes)
            .unwrap();
    let stream: Vec<u8> = (1u8..=11).flat_map(|key| [key; 20]).collect();
    assert_eq!(
        child(&full, 9),
        Some(branch([
            (0, leaf(&stream)),
            (1, leaf(&11u64.to_le_bytes()))
        ]))
    );
    // The top-level sets at slots 7 and 44 are empty and unaffected.
    assert!(full.slots().nth(7).unwrap().capture.is_some());
    // Missing node images or a wrong count leave only qus unknown.
    assert!(child(&report(&image), 9).is_none());
    for count in [10, 12] {
        set_qus(&mut image, 1, 1, count);
        let partial =
            Node115RootReport::from_compact_exchange_with_address_nodes(&image, HEIGHT, &nodes)
                .unwrap();
        assert!(child(&partial, 9).is_none());
        assert!(child(&partial, 0).is_some());
        assert!(partial.to_string().contains("[0.9] qus"));
    }
}

#[test]
fn local_engine_reports_every_locus_child_missing() {
    use global_constants::ChainName;
    use hl_node::engine::NodeEngine;
    let data = std::env::temp_dir().join(format!(
        "hl-node-locus-report-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&data).unwrap();
    let engine = NodeEngine::open_or_restore(ChainName::Local, &data).unwrap();
    let local = engine.node115_root_report();
    assert_eq!(local.missing_locus_children().count(), 16);
    assert!(local.to_string().contains("; locus missing 16/16 children [0.0] ctx"));
    drop(engine);
    std::fs::remove_dir_all(data).unwrap();
}
