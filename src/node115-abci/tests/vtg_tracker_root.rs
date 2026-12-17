use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, blake3_hash, compute_reduction_node_root, encode_reduction_node,
    vtg_tracker::{
        VtgEntryValue, VtgRecord, VtgTrackerRootInput, reduce_entry_value, reduce_vtg_tracker,
    },
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-record-root/oracle.tsv");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Key bytes of the oracle's map value cases (`vtg_reference.key`).
fn key<const N: usize>(seed: usize) -> [u8; N] {
    core::array::from_fn(|i| ((seed * 29 + i * 13 + 1) & 0xff) as u8)
}

fn tracker(name: &[u8], records: usize) -> VtgTrackerRootInput {
    VtgTrackerRootInput {
        name: name.to_vec(),
        records: vec![VtgRecord::default(); records],
    }
}

fn rows(kind: &str) -> Vec<Vec<&'static str>> {
    ORACLE
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|fields| fields[0] == kind)
        .collect()
}

fn check(node: &ReductionNode, preimage: &str, root: &str, label: &str) {
    assert_eq!(
        hex(&encode_reduction_node(node).unwrap()),
        preimage,
        "{label}"
    );
    assert_eq!(
        hex(&compute_reduction_node_root(node).unwrap()),
        root,
        "{label}"
    );
}

#[test]
fn slot32_subtrees_match_the_emulated_oracle() {
    let rows = rows("slot32");
    assert_eq!(rows.len(), 15);
    for row in rows {
        let name = if row[1] == "-" {
            Vec::new()
        } else {
            unhex(row[1])
        };
        let records: usize = row[2].parse().unwrap();
        let node = reduce_vtg_tracker(&tracker(&name, records));
        check(&node, row[3], row[4], &format!("{} {records}", row[1]));
    }
}

#[test]
fn map_values_match_the_emulated_oracle() {
    let rows = rows("value");
    assert_eq!(rows.len(), 6);
    for row in rows {
        let first: usize = row[1].parse().unwrap();
        let second: usize = row[2].parse().unwrap();
        let value = VtgEntryValue {
            first: (0..first).map(key::<32>).collect(),
            second: (0..second).map(|i| key::<20>(100 + i)).collect(),
        };
        check(
            &reduce_entry_value(&value),
            row[3],
            row[4],
            &format!("{first} {second}"),
        );
    }
}

fn leaf(bytes: &[u8]) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(bytes))
}

fn nested(rows: Vec<(u64, ReductionNode)>) -> ReductionNode {
    ReductionNode::Nested(
        rows.into_iter()
            .map(|(index, value)| ReductionRow { index, value })
            .collect(),
    )
}

fn repeat(word: u64, times: usize) -> Vec<u8> {
    word.to_le_bytes().repeat(times)
}

/// The slot 32 subtree written out row by row, with switches for the
/// alternative encodings a model could plausibly choose instead.
#[derive(Clone, Copy, Default)]
struct Variant {
    unprefixed_name: bool,
    zero_width_absent: bool,
    key_column_absent: bool,
    none_as_zero: bool,
    none_once: bool,
    inner_map_absent: bool,
    count_delta: i64,
}

fn spelled(name: &[u8], records: usize, v: Variant) -> ReductionNode {
    let mut name_leaf = if v.unprefixed_name {
        Vec::new()
    } else {
        (name.len() as u64).to_le_bytes().to_vec()
    };
    name_leaf.extend_from_slice(name);
    let mut map = Vec::new();
    if records > 0 {
        if !v.key_column_absent {
            map.push((0, leaf(b"")));
        }
        let none = if v.none_as_zero { 0 } else { 1 };
        let times = if v.none_once { 1 } else { records };
        let mut record = vec![(0, nested(vec![(1, leaf(&repeat(none, times)))]))];
        if !v.inner_map_absent {
            record.push((1, nested(vec![(2, leaf(&repeat(0, records)))])));
        }
        map.push((1, nested(record)));
    }
    let total = (records as i64 + v.count_delta) as u64;
    map.push((2, leaf(&total.to_le_bytes())));
    let mut slot = vec![(0, leaf(&name_leaf))];
    if !v.zero_width_absent {
        slot.push((1, nested(Vec::new())));
    }
    slot.push((2, nested(map)));
    nested(slot)
}

#[test]
fn spelled_rows_equal_the_model_and_alternatives_are_rejected() {
    let name = b"vtg";
    let base = reduce_vtg_tracker(&tracker(name, 3));
    assert_eq!(spelled(name, 3, Variant::default()), base);
    let root = compute_reduction_node_root(&base).unwrap();
    let alternatives: [fn(&mut Variant); 8] = [
        |v| v.unprefixed_name = true,
        |v| v.zero_width_absent = true,
        |v| v.key_column_absent = true,
        |v| v.none_as_zero = true,
        |v| v.none_once = true,
        |v| v.inner_map_absent = true,
        |v| v.count_delta = 1,
        |v| v.count_delta = -1,
    ];
    for (i, set) in alternatives.into_iter().enumerate() {
        let mut variant = Variant::default();
        set(&mut variant);
        let other = compute_reduction_node_root(&spelled(name, 3, variant)).unwrap();
        assert_ne!(other, root, "alternative {i}");
    }
    // An empty records map keeps only the count leaf, as in
    // RE-009-node115-rmp-vtg-empty-root.
    assert_eq!(
        reduce_vtg_tracker(&tracker(name, 0)),
        spelled(name, 0, Variant::default())
    );
    // The record count alone changes the subtree.
    assert_ne!(reduce_vtg_tracker(&tracker(name, 2)), base);
}

#[test]
fn map_value_sets_keep_their_children_apart() {
    let one = VtgEntryValue {
        first: vec![key::<32>(0)],
        second: Vec::new(),
    };
    let expected = nested(vec![
        (
            0,
            nested(vec![
                (0, leaf(&key::<32>(0))),
                (1, leaf(b"")),
                (2, leaf(&1u64.to_le_bytes())),
            ]),
        ),
        (1, nested(vec![(2, leaf(&0u64.to_le_bytes()))])),
    ]);
    assert_eq!(reduce_entry_value(&one), expected);
    // Controls: swapped key order, and the zero-sized value column dropped.
    let two = VtgEntryValue {
        first: vec![key::<32>(0), key::<32>(1)],
        second: vec![key::<20>(100)],
    };
    let mut swapped = two.clone();
    swapped.first.swap(0, 1);
    assert_ne!(reduce_entry_value(&two), reduce_entry_value(&swapped));
    let dropped = nested(vec![
        (
            0,
            nested(vec![
                (0, leaf(&key::<32>(0))),
                (2, leaf(&1u64.to_le_bytes())),
            ]),
        ),
        (1, nested(vec![(2, leaf(&0u64.to_le_bytes()))])),
    ]);
    assert_ne!(reduce_entry_value(&one), dropped);
}
