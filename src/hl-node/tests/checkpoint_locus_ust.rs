//! Locus child 4 (`ust`) read from a compact Exchange image with a
//! borrowed row buffer. Expected trees are built from independently stated
//! user records, column by column, following packet
//! RE-009-i11359-compact-locus-ust: [0] Address stream, [1] the ten value
//! columns, [2] the table word at +0x30. The field offset comes from the
//! pinned capture table, not from the implementation.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, blake3_hash, signature_tracker::PackedDateTime,
};
use std::collections::BTreeMap;

const CAPTURES: &str = include_str!(
    "../../../research/work-items/RE-009-node115-locus-context-root-captures/captures.tsv"
);
const HEIGHT: u64 = 41;
const ROWS_ID: u64 = 0x9000;

fn ust_offset() -> usize {
    let row = CAPTURES
        .lines()
        .find(|line| line.starts_with("0.4\t"))
        .unwrap();
    let cols: Vec<_> = row.split('\t').collect();
    assert_eq!(cols[1], "ust");
    assert_eq!(cols[3], "0x6479420");
    assert_eq!(cols[4], "0x46a4900");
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

fn ust(image: &[u8], allocations: &Allocations) -> Option<ReductionNode> {
    report(image, allocations)
        .locus_children()
        .nth(4)
        .unwrap()
        .capture
        .cloned()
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

/// (date word, seconds, fraction); the low date nibble is a flag.
type Clock = (i32, u32, u32);

#[derive(Clone)]
struct User {
    key: u8,
    /// Value +0, +8, +0x10, +0x18, +0x20, +0x28 (children 0, 1, 2, 3, 5, 7).
    words: [u64; 6],
    /// Value +0x30 (child 4).
    clock: Clock,
    /// Value +0x3e (child 6).
    flag: u8,
    /// Value +0x3c (child 8), 0 to 4.
    kind: u8,
    /// Value +0x3d (child 9): None, or Some(bool).
    option: Option<bool>,
}

/// A 0x60-byte row: hash word at +0, 64-byte value at +0x8, Address at
/// +0x48, padding. Bytes the visitor does not read are filler.
fn row(u: &User) -> Vec<u8> {
    let mut r = vec![0xa5; 0x60];
    let v = 0x8;
    for (w, at) in u.words.iter().zip([0, 8, 0x10, 0x18, 0x20, 0x28]) {
        r[v + at..v + at + 8].copy_from_slice(&w.to_le_bytes());
    }
    let c = v + 0x30;
    r[c..c + 4].copy_from_slice(&u.clock.0.to_le_bytes());
    r[c + 4..c + 8].copy_from_slice(&u.clock.1.to_le_bytes());
    r[c + 8..c + 12].copy_from_slice(&u.clock.2.to_le_bytes());
    r[v + 0x3c] = u.kind;
    r[v + 0x3d] = match u.option {
        None => 2,
        Some(b) => u8::from(b),
    };
    r[v + 0x3e] = u.flag;
    r[0x48..0x5c].fill(u.key);
    r
}

/// Table at Locus +0x968: capacity +0, rows +0x8, length +0x10, count
/// +0x30; the other words are filler.
fn fixture(users: &[User], count: u64) -> (Vec<u8>, Allocations) {
    let mut image = compact_image();
    let at = ust_offset();
    let table = &mut image[at..at + 0x48];
    table.fill(0x3c);
    let id = if users.is_empty() { 0 } else { ROWS_ID };
    for (off, w) in [
        (0, users.len() as u64 + 2),
        (8, id),
        (0x10, users.len() as u64),
        (0x30, count),
    ] {
        table[off..off + 8].copy_from_slice(&w.to_le_bytes());
    }
    let mut allocations = Allocations::new();
    if !users.is_empty() {
        allocations.insert(ROWS_ID, users.iter().flat_map(row).collect());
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

fn expected(users: &[User], count: u64) -> ReductionNode {
    if users.is_empty() {
        return branch([(2, words_leaf([count]))]);
    }
    let keys: Vec<u8> = users.iter().flat_map(|u| [u.key; 20]).collect();
    let word = |i: usize| words_leaf(users.iter().map(|u| u.words[i]));
    let clocks: Vec<u8> = users
        .iter()
        .flat_map(|u| {
            let (date, secs, frac) = u.clock;
            PackedDateTime { date, secs, frac }.leaf_bytes()
        })
        .collect();
    let flags: Vec<u8> = users.iter().map(|u| u.flag).collect();
    let somes: Vec<u64> = users
        .iter()
        .filter_map(|u| u.option.map(u64::from))
        .collect();
    let mut option = Vec::new();
    if !somes.is_empty() {
        option.push((0, branch([(0, words_leaf(somes))])));
    }
    option.push((
        1,
        words_leaf(users.iter().map(|u| u64::from(u.option.is_some()))),
    ));
    let values = branch([
        (0, word(0)),
        (1, word(1)),
        (2, word(2)),
        (3, word(3)),
        (4, leaf(&clocks)),
        (5, word(4)),
        (6, leaf(&flags)),
        (7, word(5)),
        (
            8,
            branch([(0, words_leaf(users.iter().map(|u| u64::from(u.kind))))]),
        ),
        (9, branch(option)),
    ]);
    branch([(0, leaf(&keys)), (1, values), (2, words_leaf([count]))])
}

fn user(key: u8, k: u64, kind: u8, option: Option<bool>) -> User {
    User {
        key,
        words: [k + 1, k + 2, 0, k + 4, k + 5, k + 6],
        // Year 2025, ordinal 100, flag nibble 3.
        clock: ((2025 << 13) | (100 << 4) | 3, 7200 + k as u32, 9),
        flag: (k % 2) as u8,
        kind,
        option,
    }
}

#[test]
fn empty_table_hashes_only_the_count_word() {
    let (image, allocations) = fixture(&[], 0);
    assert_eq!(ust(&image, &allocations), Some(expected(&[], 0)));
    assert_eq!(
        ust(&compact_image(), &Allocations::new()),
        Some(expected(&[], 0))
    );
}

#[test]
fn rows_stream_each_column_in_dense_order() {
    let users = [
        user(0x11, 100, 0, Some(true)),
        user(0x22, 201, 4, None),
        user(0x33, 300, 2, Some(false)),
    ];
    let (image, allocations) = fixture(&users, 3);
    let got = ust(&image, &allocations).unwrap();
    assert_eq!(got, expected(&users, 3));
    let mut reversed = users.clone();
    reversed.reverse();
    let (image, allocations) = fixture(&reversed, 3);
    let other = ust(&image, &allocations).unwrap();
    assert_eq!(other, expected(&reversed, 3));
    assert_ne!(other, got);
}

#[test]
fn option_payload_appears_only_once_some_row_has_a_value() {
    let none = [user(0x11, 1, 1, None), user(0x22, 2, 3, None)];
    let (image, allocations) = fixture(&none, 2);
    let got = ust(&image, &allocations).unwrap();
    assert_eq!(got, expected(&none, 2));
    let ReductionNode::Nested(top) = &got else {
        panic!()
    };
    let ReductionNode::Nested(columns) = &top[1].value else {
        panic!()
    };
    let ReductionNode::Nested(option) = &columns[9].value else {
        panic!()
    };
    assert_eq!(option.len(), 1);
    assert_eq!(option[0].index, 1);
    // Some(false) still creates the payload branch.
    let one = [user(0x11, 1, 1, None), user(0x22, 2, 3, Some(false))];
    let (image, allocations) = fixture(&one, 2);
    assert_eq!(ust(&image, &allocations), Some(expected(&one, 2)));
    assert_ne!(ust(&image, &allocations), Some(got));
}

#[test]
fn count_word_and_unread_bytes() {
    let users = [user(0x11, 5, 0, Some(true)), user(0x22, 6, 1, None)];
    let (image, allocations) = fixture(&users, 9);
    let want = ust(&image, &allocations).unwrap();
    assert_eq!(want, expected(&users, 9));
    let at = ust_offset();
    for off in [0, 0x18, 0x20, 0x28, 0x38, 0x40] {
        let mut changed = image.clone();
        changed[at + off] ^= 0xff;
        assert_eq!(
            ust(&changed, &allocations).as_ref(),
            Some(&want),
            "table +{off:#x}"
        );
    }
    // Row hash word, clock padding byte +0x3f of the value, row padding.
    for off in [0, 7, 0x8 + 0x3f, 0x5c, 0x5f] {
        let mut changed = allocations.clone();
        changed.get_mut(&ROWS_ID).unwrap()[0x60 + off] ^= 0xff;
        assert_eq!(ust(&image, &changed).as_ref(), Some(&want), "row +{off:#x}");
    }
    // Read bytes change it: qwords, clock (its date probe skips the flag
    // nibble), enum, option, flag and key.
    for off in [
        0x8, 0x10, 0x18, 0x20, 0x28, 0x30, 0x39, 0x3c, 0x44, 0x45, 0x46, 0x48, 0x5b,
    ] {
        let mut changed = allocations.clone();
        changed.get_mut(&ROWS_ID).unwrap()[off] ^= 0x01;
        assert_ne!(ust(&image, &changed).as_ref(), Some(&want), "row +{off:#x}");
    }
}

#[test]
fn inconsistent_tables_leave_only_ust_unknown() {
    let users = [user(0x11, 1, 0, Some(true)), user(0x22, 2, 4, None)];
    let (image, allocations) = fixture(&users, 2);
    let known: Vec<_> = report(&image, &allocations)
        .locus_children()
        .filter(|c| c.capture.is_some())
        .map(|c| c.index)
        .collect();
    assert!(known.contains(&4));
    let at = ust_offset();
    let byte = |off: usize, b: u8| {
        let mut a = allocations.clone();
        a.get_mut(&ROWS_ID).unwrap()[off] = b;
        (image.clone(), a)
    };
    let mut null = image.clone();
    null[at + 8..at + 16].fill(0);
    let mut long = image.clone();
    long[at + 0x10..at + 0x18].copy_from_slice(&3u64.to_le_bytes());
    let mut short = allocations.clone();
    short.get_mut(&ROWS_ID).unwrap().truncate(2 * 0x60 - 1);
    let cases = [
        ("missing row buffer", (image.clone(), Allocations::new())),
        ("short row buffer", (image.clone(), short)),
        ("null rows with a length", (null, allocations.clone())),
        ("length past the buffer", (long, allocations.clone())),
        ("duplicate key", byte(0x60 + 0x48, 0x11)),
        ("flag 2", byte(0x8 + 0x3e, 2)),
        ("enum 5", byte(0x8 + 0x3c, 5)),
        ("option 3", byte(0x8 + 0x3d, 3)),
    ];
    for (what, (image, allocations)) in cases {
        let (image, allocations) = if what == "duplicate key" {
            let mut a = allocations;
            a.get_mut(&ROWS_ID).unwrap()[0x60 + 0x48..0x60 + 0x5c].fill(0x11);
            (image, a)
        } else {
            (image, allocations)
        };
        let r = report(&image, &allocations);
        let now: Vec<_> = r
            .locus_children()
            .filter(|c| c.capture.is_some())
            .map(|c| c.index)
            .collect();
        let want: Vec<_> = known.iter().copied().filter(|i| *i != 4).collect();
        assert_eq!(now, want, "{what}");
        assert!(r.to_string().contains("[0.4] ust"), "{what}");
    }
}
