//! Locus child 15 (`msc`) read from a compact Exchange image. Expected trees
//! follow the raw table of RE-009-node115-rmp-locus-misc-root: [0] apw
//! binary64 bytes at +0x20, [1] ape and [2] tse bytes at +0x38 and +0x39,
//! [3] mts and [4] nts qwords at +0x28 and +0x30, [5] the uts Address/u64
//! map at +0, [6] scr byte at +0x3a. The field offset comes from the pinned
//! capture table, not from the implementation.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};
use std::collections::BTreeMap;

const CAPTURES: &str = include_str!(
    "../../../research/work-items/RE-009-node115-locus-context-root-captures/captures.tsv"
);
const HEIGHT: u64 = 41;

fn msc_offset() -> usize {
    let row = CAPTURES
        .lines()
        .find(|line| line.starts_with("0.15\t"))
        .unwrap();
    let cols: Vec<_> = row.split('\t').collect();
    assert_eq!(cols[1], "msc");
    assert_eq!(cols[4], "0x3d24cb0");
    usize::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap()
}

fn compact_image() -> Vec<u8> {
    let mut bytes = vec![0; 0x42c8];
    bytes[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    bytes
}

fn put(image: &mut [u8], at: usize, value: u64) {
    let at = msc_offset() + at;
    image[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn msc(image: &[u8], allocations: &BTreeMap<u64, Vec<u8>>) -> Option<ReductionNode> {
    let borrowed: BTreeMap<u64, &[u8]> = allocations
        .iter()
        .map(|(k, v)| (*k, v.as_slice()))
        .collect();
    let report =
        Node115RootReport::from_compact_exchange_with_allocations(image, HEIGHT, &borrowed)
            .unwrap();
    report.locus_children().nth(15).unwrap().capture.cloned()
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

/// Expected subtree from independently stated inputs. `uts` is a list of
/// (key byte, value) in visit order.
fn expected(
    apw: u64,
    ape: u8,
    tse: u8,
    mts: u64,
    nts: u64,
    uts: &[(u8, u64)],
    scr: u8,
) -> ReductionNode {
    let mut map = Vec::new();
    if !uts.is_empty() {
        let keys: Vec<u8> = uts.iter().flat_map(|(k, _)| [*k; 20]).collect();
        let values: Vec<u8> = uts.iter().flat_map(|(_, v)| v.to_le_bytes()).collect();
        map.push((0, leaf(&keys)));
        map.push((1, leaf(&values)));
    }
    map.push((2, leaf(&(uts.len() as u64).to_le_bytes())));
    branch([
        (0, leaf(&apw.to_le_bytes())),
        (1, leaf(&[ape])),
        (2, leaf(&[tse])),
        (3, leaf(&mts.to_le_bytes())),
        (4, leaf(&nts.to_le_bytes())),
        (5, branch(map)),
        (6, leaf(&[scr])),
    ])
}

/// Scalars with distinct, non-palindromic values; apw is binary64 -0.0.
fn scalars() -> Vec<u8> {
    let mut image = compact_image();
    put(&mut image, 0x20, (-0.0f64).to_bits());
    put(&mut image, 0x28, 0x0102_0304_0506_0708);
    put(&mut image, 0x30, 0x1112_1314_1516_1718);
    let at = msc_offset();
    image[at + 0x38] = 1;
    image[at + 0x39] = 0;
    image[at + 0x3a] = 1;
    image
}

#[test]
fn zero_field_is_known_with_a_count_only_map() {
    assert_eq!(msc_offset(), 0xa38);
    assert_eq!(
        msc(&compact_image(), &BTreeMap::new()),
        Some(expected(0, 0, 0, 0, 0, &[], 0))
    );
}

#[test]
fn scalars_use_their_own_offsets_and_keep_signed_zero() {
    let image = scalars();
    let before = msc(&image, &BTreeMap::new()).unwrap();
    assert_eq!(
        before,
        expected(
            (-0.0f64).to_bits(),
            1,
            0,
            0x0102_0304_0506_0708,
            0x1112_1314_1516_1718,
            &[],
            1
        )
    );
    // -0.0 and +0.0 differ only in apw.
    let mut positive = image.clone();
    put(&mut positive, 0x20, 0);
    assert_ne!(msc(&positive, &BTreeMap::new()).unwrap(), before);
    // A change of one input changes only its own child.
    for (at, child) in [
        (0x27, 0),
        (0x38, 1),
        (0x39, 2),
        (0x2f, 3),
        (0x37, 4),
        (0x3a, 6),
    ] {
        let mut mutated = image.clone();
        let byte = &mut mutated[msc_offset() + at];
        *byte = if at >= 0x38 { *byte ^ 1 } else { *byte ^ 0x5a };
        let after = msc(&mutated, &BTreeMap::new()).unwrap();
        let (ReductionNode::Nested(a), ReductionNode::Nested(b)) = (&before, &after) else {
            panic!("msc is a branch")
        };
        let changed: Vec<_> = a
            .iter()
            .zip(b)
            .filter(|(x, y)| x != y)
            .map(|(x, _)| x.index)
            .collect();
        assert_eq!(changed, [child], "offset {at:#x}");
    }
}

#[test]
fn uts_ring_streams_keys_and_values_in_visit_order() {
    let mut image = scalars();
    // Capacity 3, head 2: the second entry wraps to index 0.
    let mut buffer = vec![0xcd; 3 * 0x20];
    for (slot, key, value) in [(2usize, 0x61u8, 0x0a0bu64), (0, 0x62, 0x0c0d)] {
        buffer[slot * 0x20..slot * 0x20 + 20].fill(key);
        buffer[slot * 0x20 + 0x18..slot * 0x20 + 0x20].copy_from_slice(&value.to_le_bytes());
    }
    for (i, w) in [3u64, 7, 2, 2].into_iter().enumerate() {
        put(&mut image, 8 * i, w);
    }
    let allocations = BTreeMap::from([(7, buffer)]);
    assert_eq!(
        msc(&image, &allocations),
        Some(expected(
            (-0.0f64).to_bits(),
            1,
            0,
            0x0102_0304_0506_0708,
            0x1112_1314_1516_1718,
            &[(0x61, 0x0a0b), (0x62, 0x0c0d)],
            1
        ))
    );
    // Missing or short backing store, or a duplicate key: msc unknown.
    assert_eq!(msc(&image, &BTreeMap::new()), None);
    let mut short = allocations.clone();
    short.get_mut(&7).unwrap().truncate(0x5f);
    assert_eq!(msc(&image, &short), None);
    let mut duplicate = allocations.clone();
    duplicate.get_mut(&7).unwrap()[..20].fill(0x61);
    assert_eq!(msc(&image, &duplicate), None);
}

#[test]
fn uts_tree_form_reads_separate_value_and_key_arrays() {
    let mut image = compact_image();
    for (i, w) in [1u64 << 63, 9, 0, 2].into_iter().enumerate() {
        put(&mut image, 8 * i, w);
    }
    // Leaf node: values at 8 + 8*i, keys at 0x60 + 20*i, length +0x13e.
    let mut node = vec![0x77; 0x140];
    node[..8].fill(0);
    for (i, (key, value)) in [(0x71u8, 5u64), (0x72, 6)].into_iter().enumerate() {
        node[8 + 8 * i..16 + 8 * i].copy_from_slice(&value.to_le_bytes());
        node[0x60 + 20 * i..0x74 + 20 * i].fill(key);
    }
    node[0x13e..0x140].copy_from_slice(&2u16.to_le_bytes());
    let allocations = BTreeMap::from([(9, node)]);
    assert_eq!(
        msc(&image, &allocations),
        Some(expected(0, 0, 0, 0, 0, &[(0x71, 5), (0x72, 6)], 0))
    );
}

#[test]
fn invalid_bools_leave_only_msc_unknown() {
    let base = Node115RootReport::from_compact_exchange(&scalars(), HEIGHT).unwrap();
    for at in [0x38, 0x39, 0x3a] {
        let mut image = scalars();
        image[msc_offset() + at] = 2;
        let report = Node115RootReport::from_compact_exchange(&image, HEIGHT).unwrap();
        assert!(report.locus_children().nth(15).unwrap().capture.is_none());
        for i in 0..15 {
            assert_eq!(
                report.locus_children().nth(i).unwrap().capture,
                base.locus_children().nth(i).unwrap().capture
            );
        }
        assert!(report.to_string().ends_with("[0.15] msc"));
    }
}
