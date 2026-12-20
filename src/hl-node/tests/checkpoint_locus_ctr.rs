//! Locus child 10 (`ctr`) read from a compact Exchange image.
//!
//! Expected trees are derived independently from the pinned #115 capture
//! table (`RE-009-node115-locus-context-root-captures/captures.tsv`) and
//! `RE-009-i11359-compact-locus-ctr`:
//! - Top-level `ctr` at Locus +0xa78 (0x100 bytes, visitor 0x3d2e000):
//!   [0..=5] qwords `tn`, `vn`, `tc`, `sc`, `to`, `so` (+0xc8..+0xf8),
//!   [6] `ac` (+0x00, 0xc8 bytes, visitor 0x3b83280),
//!   [7] qword `ad` (+0xf8).
//! - `ctr.ac`: [0..=3] qwords `p`, `m`, `l`, `L` (+0x30..+0x50),
//!   [4..=6] five-word groups `M`, `b`, `c` (+0x50, +0x78, +0xa0, visitor 0x3b83490),
//!   [7..=8] `(word, Time)` pairs `s`, `t` (+0x00, +0x18, visitor 0x4306a30).
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};

const CAPTURES: &str = include_str!(
    "../../../research/work-items/RE-009-node115-locus-context-root-captures/captures.tsv"
);
const HEIGHT: u64 = 41;

fn ctr_offset() -> usize {
    let row = CAPTURES
        .lines()
        .find(|line| line.starts_with("0.10\t"))
        .unwrap();
    let cols: Vec<_> = row.split('\t').collect();
    assert_eq!(cols[1], "ctr");
    assert_eq!(cols[3], "0x64794c0");
    assert_eq!(cols[4], "0x3d2e000");
    assert_eq!(cols[5], "0x3d251d0");
    usize::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap()
}

fn compact_image() -> Vec<u8> {
    let mut bytes = vec![0; 0x42c8];
    bytes[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    bytes
}

fn put_u64(image: &mut [u8], rel: usize, value: u64) {
    let at = ctr_offset() + rel;
    image[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_clock(
    image: &mut [u8],
    rel: usize,
    year: i32,
    ordinal: i32,
    flags: u32,
    secs: u32,
    frac: u32,
) {
    let at = ctr_offset() + rel;
    let date = (year << 13) | ((ordinal & 0x1ff) << 4) | (flags as i32 & 0xf);
    image[at..at + 4].copy_from_slice(&date.to_le_bytes());
    image[at + 4..at + 8].copy_from_slice(&secs.to_le_bytes());
    image[at + 8..at + 12].copy_from_slice(&frac.to_le_bytes());
}

fn ctr(image: &[u8]) -> Option<ReductionNode> {
    let report = Node115RootReport::from_compact_exchange(image, HEIGHT).unwrap();
    report.locus_children().nth(10).unwrap().capture.cloned()
}

fn leaf(bytes: &[u8]) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(bytes))
}

fn word(n: u64) -> ReductionNode {
    leaf(&n.to_le_bytes())
}

fn clock_leaf(unix_secs: i64, frac: u32) -> ReductionNode {
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&unix_secs.to_le_bytes());
    out[8..].copy_from_slice(&frac.to_le_bytes());
    leaf(&out)
}

fn branch(rows: impl IntoIterator<Item = (u64, ReductionNode)>) -> ReductionNode {
    ReductionNode::Nested(
        rows.into_iter()
            .map(|(index, value)| ReductionRow { index, value })
            .collect(),
    )
}

fn expected(
    outer: [u64; 7],
    ac_words: [u64; 4],
    ac_groups: [[u64; 5]; 3],
    ac_pairs: [(u64, i64, u32); 2],
) -> ReductionNode {
    let group_node = |g: [u64; 5]| branch((0..5).map(|i| (i as u64, word(g[i]))));
    let pair_node = |(n, unix, frac)| branch([(0, word(n)), (1, clock_leaf(unix, frac))]);
    let ac = branch([
        (0, word(ac_words[0])),
        (1, word(ac_words[1])),
        (2, word(ac_words[2])),
        (3, word(ac_words[3])),
        (4, group_node(ac_groups[0])),
        (5, group_node(ac_groups[1])),
        (6, group_node(ac_groups[2])),
        (7, pair_node(ac_pairs[0])),
        (8, pair_node(ac_pairs[1])),
    ]);
    branch([
        (0, word(outer[0])),
        (1, word(outer[1])),
        (2, word(outer[2])),
        (3, word(outer[3])),
        (4, word(outer[4])),
        (5, word(outer[5])),
        (6, ac),
        (7, word(outer[6])),
    ])
}

fn collect_leaves(
    node: &ReductionNode,
    prefix: &mut Vec<u64>,
    out: &mut Vec<(Vec<u64>, [u8; 32])>,
) {
    match node {
        ReductionNode::Leaf(digest) => out.push((prefix.clone(), *digest)),
        ReductionNode::Nested(rows) => {
            for row in rows {
                prefix.push(row.index);
                collect_leaves(&row.value, prefix, out);
                prefix.pop();
            }
        }
    }
}

fn leaf_map(node: &ReductionNode) -> Vec<(Vec<u64>, [u8; 32])> {
    let mut prefix = Vec::new();
    let mut out = Vec::new();
    collect_leaves(node, &mut prefix, &mut out);
    out
}

#[test]
fn zero_field_is_known_with_all_thirty_leaves() {
    assert_eq!(ctr_offset(), 0xa78);
    // Raw PackedDateTime(0, 0, 0) -> year 0, ordinal 0 -> -719_529 days -> -62_167_305_600 s.
    let zero_unix: i64 = -719_529 * 86_400;
    let got = ctr(&compact_image()).expect("ctr child 10 should be known");
    let want = expected([0; 7], [0; 4], [[0; 5]; 3], [(0, zero_unix, 0); 2]);
    assert_eq!(got, want);
    assert_eq!(leaf_map(&got).len(), 30);
}

#[test]
fn populated_ctr_hashes_every_leaf_at_its_pinned_offset() {
    let mut image = compact_image();
    let outer = [
        u64::MAX,
        0x0102_0304_0506_0708,
        0x1112_1314_1516_1718,
        0x2122_2324_2526_2728,
        0x3132_3334_3536_3738,
        0x4142_4344_4546_4748,
        0x5152_5354_5556_5758,
    ];
    for (rel, val) in [0xc8, 0xd0, 0xd8, 0xe0, 0xe8, 0xf0, 0xf8]
        .into_iter()
        .zip(outer)
    {
        put_u64(&mut image, rel, val);
    }

    let ac_words = [
        0xa001_0203_0405_0607,
        0xb011_1213_1415_1617,
        0xc021_2223_2425_2627,
        0xd031_3233_3435_3637,
    ];
    for (rel, val) in [0x30, 0x38, 0x40, 0x48].into_iter().zip(ac_words) {
        put_u64(&mut image, rel, val);
    }

    let ac_groups = [
        [0x101, 0x102, 0x103, 0x104, 0x105],
        [0x201, 0x202, 0x203, 0x204, u64::MAX - 1],
        [0x301, 0x302, 0x303, 0x304, 0x305],
    ];
    for (base, vals) in [0x50usize, 0x78, 0xa0].into_iter().zip(ac_groups) {
        for (i, val) in vals.into_iter().enumerate() {
            put_u64(&mut image, base + 8 * i, val);
        }
    }

    // Pair s (+0x00): n = 0xfeed_face_cafe_babe, t = 2000-02-29T23:59:59 (leap day) + frac.
    let s_n = 0xfeed_face_cafe_babe;
    let s_unix = 951_782_400i64 + 86_399;
    let s_frac = 0x8000_0001u32;
    put_u64(&mut image, 0x00, s_n);
    put_clock(&mut image, 0x08, 2000, 60, 0xf, 86_399, s_frac);

    // Pair t (+0x18): n = 7, t = 1969-12-31T00:00:01 (pre-epoch) + frac.
    let t_n = 7u64;
    let t_unix = -86_400i64 + 1;
    let t_frac = 999_999_999u32;
    put_u64(&mut image, 0x18, t_n);
    put_clock(&mut image, 0x20, 1969, 365, 0xa, 1, t_frac);

    // Write nonzero noise into both unread 4-byte tail paddings (+0x14..+0x18, +0x2c..+0x30).
    let base = ctr_offset();
    image[base + 0x14..base + 0x18].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    image[base + 0x2c..base + 0x30].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);

    let before = ctr(&image).unwrap();
    assert_eq!(
        before,
        expected(
            outer,
            ac_words,
            ac_groups,
            [(s_n, s_unix, s_frac), (t_n, t_unix, t_frac)]
        )
    );

    // Mutating a single byte in each of the 30 leaves changes ONLY that leaf path.
    let before_leaves = leaf_map(&before);
    let probes: Vec<(usize, Vec<u64>)> = vec![
        (0xc8 + 7, vec![0]),
        (0xd0 + 7, vec![1]),
        (0xd8 + 7, vec![2]),
        (0xe0 + 7, vec![3]),
        (0xe8 + 7, vec![4]),
        (0xf0 + 7, vec![5]),
        (0xf8 + 7, vec![7]),
        (0x30 + 7, vec![6, 0]),
        (0x38 + 7, vec![6, 1]),
        (0x40 + 7, vec![6, 2]),
        (0x48 + 7, vec![6, 3]),
        (0x50, vec![6, 4, 0]),
        (0x58 + 3, vec![6, 4, 1]),
        (0x60 + 5, vec![6, 4, 2]),
        (0x68 + 6, vec![6, 4, 3]),
        (0x70 + 7, vec![6, 4, 4]),
        (0x78, vec![6, 5, 0]),
        (0x80 + 3, vec![6, 5, 1]),
        (0x88 + 5, vec![6, 5, 2]),
        (0x90 + 6, vec![6, 5, 3]),
        (0x98 + 7, vec![6, 5, 4]),
        (0xa0, vec![6, 6, 0]),
        (0xa8 + 3, vec![6, 6, 1]),
        (0xb0 + 5, vec![6, 6, 2]),
        (0xb8 + 6, vec![6, 6, 3]),
        (0xc0 + 7, vec![6, 6, 4]),
        (0x07, vec![6, 7, 0]),
        (0x08 + 9, vec![6, 7, 1]),
        (0x18 + 7, vec![6, 8, 0]),
        (0x20 + 9, vec![6, 8, 1]),
    ];
    assert_eq!(probes.len(), 30);
    for (rel, path) in probes {
        let mut mutated = image.clone();
        mutated[base + rel] ^= 0x5a;
        let after_leaves = leaf_map(&ctr(&mutated).unwrap());
        let changed: Vec<_> = before_leaves
            .iter()
            .zip(&after_leaves)
            .filter(|(a, b)| a != b)
            .map(|((p, _), _)| p.clone())
            .collect();
        assert_eq!(changed, vec![path], "relative offset {rel:#x}");
    }
}

#[test]
fn unread_padding_flag_nibbles_and_adjacent_fields_do_not_affect_ctr() {
    let mut image = compact_image();
    put_clock(&mut image, 0x08, 2025, 180, 0x0, 42, 777);
    put_clock(&mut image, 0x20, 1970, 1, 0x0, 0, 123);
    let baseline = ctr(&image).unwrap();

    let base = ctr_offset();
    // Mutate all 8 tail-padding bytes inside ctr.ac pairs.
    for rel in (0x14..0x18).chain(0x2c..0x30) {
        image[base + rel] ^= 0xff;
    }
    // Mutate the unread low 4 flag bits of both PackedDateTime dates.
    image[base + 0x08] ^= 0x0f;
    image[base + 0x20] ^= 0x0f;
    // Mutate immediately adjacent bytes outside [0xa78, 0xb78).
    image[base - 1] ^= 0xff;
    image[base + 0x100] ^= 0xff;

    assert_eq!(ctr(&image).unwrap(), baseline);
}
