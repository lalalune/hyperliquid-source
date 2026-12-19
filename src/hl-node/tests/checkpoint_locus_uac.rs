//! Locus child 11 (`uac`) read from a compact Exchange image with a
//! borrowed row buffer. Expected trees are built from independently stated
//! activity records, column by column, following packet
//! RE-009-i11359-compact-locus-uac: [0] Address stream, [1] the nine record
//! columns (23 leaves), [2] the table word at +0x30. The field offset comes
//! from the pinned capture table, not from the implementation.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, blake3_hash, signature_tracker::PackedDateTime,
};
use std::collections::BTreeMap;

const CAPTURES: &str = include_str!(
    "../../../research/work-items/RE-009-node115-locus-context-root-captures/captures.tsv"
);
const HEIGHT: u64 = 41;
const ROWS_ID: u64 = 0x7000;

fn uac_offset() -> usize {
    let row = CAPTURES
        .lines()
        .find(|line| line.starts_with("0.11\t"))
        .unwrap();
    let cols: Vec<_> = row.split('\t').collect();
    assert_eq!(cols[1], "uac");
    assert_eq!(cols[3], "0x64794e8");
    assert_eq!(cols[4], "0x46a5870");
    usize::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap()
}

fn compact_image() -> Vec<u8> {
    let mut bytes = vec![0; 0x42c8];
    bytes[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    bytes
}

type Allocations = BTreeMap<u64, Vec<u8>>;

fn report(image: &[u8], allocations: &Allocations) -> Node115RootReport {
    let borrowed: BTreeMap<u64, &[u8]> = allocations
        .iter()
        .map(|(k, v)| (*k, v.as_slice()))
        .collect();
    Node115RootReport::from_compact_exchange_with_allocations(image, HEIGHT, &borrowed).unwrap()
}

fn uac(image: &[u8], allocations: &Allocations) -> Option<ReductionNode> {
    report(image, allocations)
        .locus_children()
        .nth(11)
        .unwrap()
        .capture
        .cloned()
}

fn leaf(bytes: &[u8]) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(bytes))
}

fn branch(children: impl IntoIterator<Item = ReductionNode>) -> ReductionNode {
    ReductionNode::Nested(
        children
            .into_iter()
            .enumerate()
            .map(|(index, value)| ReductionRow {
                index: index as u64,
                value,
            })
            .collect(),
    )
}

/// (date word, seconds, fraction); the low date nibble is a flag.
type Clock = (i32, u32, u32);

#[derive(Clone)]
struct Activity {
    key: u8,
    /// Record +0x30, +0x38, +0x40, +0x48.
    words: [u64; 4],
    /// Record +0x50, +0x78, +0xa0: five qwords each.
    groups: [[u64; 5]; 3],
    /// Record +0 and +0x18: qword, then a clock at +8.
    stamps: [(u64, Clock); 2],
}

/// A 0xe8-byte row: record at +0, Address at +0xd0. Bytes the visitor does
/// not read (the record's tail and the row's last four bytes) are filler.
fn row(a: &Activity) -> Vec<u8> {
    let mut r = vec![0xa5; 0xe8];
    let mut put = |at: usize, w: u64| r[at..at + 8].copy_from_slice(&w.to_le_bytes());
    for (i, w) in a.words.iter().enumerate() {
        put(0x30 + 8 * i, *w);
    }
    for (g, words) in a.groups.iter().enumerate() {
        for (i, w) in words.iter().enumerate() {
            put(0x50 + 0x28 * g + 8 * i, *w);
        }
    }
    for (s, (n, _)) in a.stamps.iter().enumerate() {
        put(0x18 * s, *n);
    }
    for (s, (_, c)) in a.stamps.iter().enumerate() {
        let at = 0x18 * s + 8;
        r[at..at + 4].copy_from_slice(&c.0.to_le_bytes());
        r[at + 4..at + 8].copy_from_slice(&c.1.to_le_bytes());
        r[at + 8..at + 12].copy_from_slice(&c.2.to_le_bytes());
    }
    r[0xd0..0xe4].fill(a.key);
    r
}

/// Table at Locus +0x9b0: capacity +0, rows +0x8, length +0x10, count
/// +0x30; the other words are filler the visitor does not read.
fn fixture(rows: &[Activity], count: u64) -> (Vec<u8>, Allocations) {
    let mut image = compact_image();
    let at = uac_offset();
    let table = &mut image[at..at + 0x48];
    table.fill(0x3c);
    let id = if rows.is_empty() { 0 } else { ROWS_ID };
    for (off, w) in [
        (0, rows.len() as u64 + 2),
        (8, id),
        (0x10, rows.len() as u64),
        (0x30, count),
    ] {
        table[off..off + 8].copy_from_slice(&w.to_le_bytes());
    }
    let mut allocations = Allocations::new();
    if !rows.is_empty() {
        allocations.insert(ROWS_ID, rows.iter().flat_map(row).collect());
    }
    (image, allocations)
}

fn words_leaf(values: impl IntoIterator<Item = u64>) -> ReductionNode {
    leaf(
        &values
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect::<Vec<_>>(),
    )
}

fn clock_leaf(clocks: impl IntoIterator<Item = Clock>) -> ReductionNode {
    let bytes: Vec<u8> = clocks
        .into_iter()
        .flat_map(|(date, secs, frac)| PackedDateTime { date, secs, frac }.leaf_bytes().to_vec())
        .collect();
    leaf(&bytes)
}

fn expected(rows: &[Activity], count: u64) -> ReductionNode {
    let count = (2, words_leaf([count]));
    if rows.is_empty() {
        return ReductionNode::Nested(vec![ReductionRow {
            index: count.0,
            value: count.1,
        }]);
    }
    let keys: Vec<u8> = rows.iter().flat_map(|a| [a.key; 20]).collect();
    let mut columns = Vec::new();
    for i in 0..4 {
        columns.push(words_leaf(rows.iter().map(|a| a.words[i])));
    }
    for g in 0..3 {
        columns.push(branch(
            (0..5).map(|i| words_leaf(rows.iter().map(|a| a.groups[g][i]))),
        ));
    }
    for s in 0..2 {
        columns.push(branch([
            words_leaf(rows.iter().map(|a| a.stamps[s].0)),
            clock_leaf(rows.iter().map(|a| a.stamps[s].1)),
        ]));
    }
    branch([leaf(&keys), branch(columns), count.1])
}

fn activity(key: u8, k: u64) -> Activity {
    Activity {
        key,
        words: [k + 1, k + 2, 0, k + 4],
        groups: [
            [k + 10, k + 11, k + 12, k + 13, k + 14],
            [0, k + 21, 0, k + 23, 0],
            [k + 30, 0, 0, 0, k + 34],
        ],
        // Year 2024, ordinal 60 (29 February), flag nibble 5, distinct
        // seconds; the second stamp keeps the all-zero default.
        stamps: [
            (k + 40, ((2024 << 13) | (60 << 4) | 5, 3600 + k as u32, 7)),
            (0, (0, 0, 0)),
        ],
    }
}

#[test]
fn empty_table_hashes_only_the_count_word() {
    let (image, allocations) = fixture(&[], 0);
    assert_eq!(uac(&image, &allocations), Some(expected(&[], 0)));
    // A zero compact image reads the same way.
    assert_eq!(
        uac(&compact_image(), &Allocations::new()),
        Some(expected(&[], 0))
    );
}

#[test]
fn rows_stream_each_of_the_23_leaves_in_dense_order() {
    let rows = [
        activity(0x11, 100),
        activity(0x22, 200),
        activity(0x33, 300),
    ];
    let (image, allocations) = fixture(&rows, 3);
    let got = uac(&image, &allocations).unwrap();
    assert_eq!(got, expected(&rows, 3));
    let ReductionNode::Nested(top) = &got else {
        panic!("uac is a branch")
    };
    let ReductionNode::Nested(columns) = &top[1].value else {
        panic!("record columns")
    };
    assert_eq!(columns.len(), 9);
    // Dense index order is the stream order: reversing it changes the tree.
    let mut reversed = rows.clone();
    reversed.reverse();
    let (image, allocations) = fixture(&reversed, 3);
    let other = uac(&image, &allocations).unwrap();
    assert_eq!(other, expected(&reversed, 3));
    assert_ne!(other, got);
}

#[test]
fn count_word_is_hashed_independently_of_the_dense_length() {
    let rows = [activity(0x11, 1), activity(0x22, 2)];
    let (image, allocations) = fixture(&rows, 9);
    let got = uac(&image, &allocations).unwrap();
    assert_eq!(got, expected(&rows, 9));
    let ReductionNode::Nested(mismatched) = got else {
        panic!()
    };
    let ReductionNode::Nested(matched) = expected(&rows, 2) else {
        panic!()
    };
    assert_eq!(mismatched[..2], matched[..2]);
    assert_ne!(mismatched[2], matched[2]);
}

#[test]
fn unread_bytes_do_not_change_the_tree() {
    let rows = [activity(0x11, 5), activity(0x22, 6)];
    let (image, allocations) = fixture(&rows, 2);
    let want = uac(&image, &allocations).unwrap();
    let at = uac_offset();
    // Table words other than +0x8, +0x10 and +0x30.
    for off in [0, 0x18, 0x20, 0x28, 0x38, 0x40] {
        let mut changed = image.clone();
        changed[at + off] ^= 0xff;
        assert_eq!(
            uac(&changed, &allocations).as_ref(),
            Some(&want),
            "table +{off:#x}"
        );
    }
    // Record tail +0xc8..+0xd0 (four bytes past each clock too) and row
    // padding +0xe4..+0xe8.
    for off in [0x14, 0x2c, 0xc8, 0xcf, 0xe4, 0xe7] {
        let mut changed = allocations.clone();
        changed.get_mut(&ROWS_ID).unwrap()[0xe8 + off] ^= 0xff;
        assert_eq!(uac(&image, &changed).as_ref(), Some(&want), "row +{off:#x}");
    }
    // Bytes the visitor reads change it (a clock's low date nibble is a
    // flag the clock writer ignores, so the date probes use its next byte).
    for off in [
        0, 9, 0x13, 0x18, 0x21, 0x30, 0x48, 0x50, 0x9f, 0xa0, 0xc7, 0xd0, 0xe3,
    ] {
        let mut changed = allocations.clone();
        changed.get_mut(&ROWS_ID).unwrap()[off] ^= 0x01;
        assert_ne!(uac(&image, &changed).as_ref(), Some(&want), "row +{off:#x}");
    }
}

#[test]
fn inconsistent_tables_leave_only_uac_unknown() {
    let rows = [activity(0x11, 1), activity(0x22, 2)];
    let (image, allocations) = fixture(&rows, 2);
    let baseline = report(&image, &allocations);
    let known: Vec<_> = baseline
        .locus_children()
        .filter(|c| c.capture.is_some())
        .map(|c| c.index)
        .collect();
    assert!(known.contains(&11));
    let at = uac_offset();
    let mut cases: Vec<(&str, Vec<u8>, Allocations)> = Vec::new();
    let mut missing = allocations.clone();
    missing.clear();
    cases.push(("missing row buffer", image.clone(), missing));
    let mut short = allocations.clone();
    short.get_mut(&ROWS_ID).unwrap().truncate(2 * 0xe8 - 1);
    cases.push(("short row buffer", image.clone(), short));
    let mut null = image.clone();
    null[at + 8..at + 16].fill(0);
    cases.push(("null rows with a length", null, allocations.clone()));
    let mut long = image.clone();
    long[at + 0x10..at + 0x18].copy_from_slice(&3u64.to_le_bytes());
    cases.push(("length past the buffer", long, allocations.clone()));
    let mut duplicate = allocations.clone();
    duplicate.get_mut(&ROWS_ID).unwrap()[0xe8 + 0xd0..0xe8 + 0xe4].fill(0x11);
    cases.push(("duplicate key", image.clone(), duplicate));
    for (what, image, allocations) in cases {
        let r = report(&image, &allocations);
        let now: Vec<_> = r
            .locus_children()
            .filter(|c| c.capture.is_some())
            .map(|c| c.index)
            .collect();
        let want: Vec<_> = known.iter().copied().filter(|i| *i != 11).collect();
        assert_eq!(now, want, "{what}");
        assert!(r.to_string().contains("[0.11] uac"), "{what}");
    }
}
