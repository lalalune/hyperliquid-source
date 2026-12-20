//! Root slot 31 (`hyper_evm`) read from a compact Exchange image.
//!
//! Expected trees are derived independently from the #115 binary layout bound
//! in `RE-009-i11359-compact-hyper-evm`:
//! - Slot 31 at Exchange +0x1108 (`0x26d8` B, visitor `0x566ff20`, 15 children).
//! - `[0]` state (`0x5209100`): three inline `0x810`-byte LtHash records
//!   (`+0xf8`, `+0xa00`, `+0x1308`) wrapped under `Some`, plus `B256 -> B256`
//!   map (`0x4da08e0`) at `+0x1b20`.
//! - `[1]` cached `SealedHeader` (`0x4305850`): 32 bytes at `+0x309..+0x329`
//!   when `OnceLock` state word at `+0x300 == 2`; `None` otherwise.
//! - `[2]`, `[3]` block queues (`0x43ca260`): `Address -> Vec<0x160B>` tx map +
//!   qword (`0x4305710`), reversed qword pair (`0x46f4560`), niche
//!   `Option<SealedHeader>` (`0x45141f0`, tag `2` is `None`).
//! - `[4, 7, 10, 14]` bool bytes (`0x1419d40`), `[5]` `Vec<(B256, Address)>`
//!   (`0x5aba2a0`), `[6]` `Vec<0xc0B>` (`0x5aba4c0`), `[8]` `BTreeSet<(u8, u64)>`
//!   (`0x53306b0`), `[9]` `Address -> qword-and-unit` map (`0x4da2e60`), `[11]`
//!   32-byte raw leaf (`0x141b7c0`), `[12]` `VecDeque<0xc0B>` (`0x57b9c00`),
//!   `[13]` `Option<u64>` (`0x4d3ebe0`).
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{
    Blake3Hasher, CaptureSlot, ReductionNode, ReductionRow, blake3_hash,
};
use std::collections::BTreeMap;

const HEIGHT: u64 = 41;
const HYPER_EVM: usize = 0x1108;

fn compact_image() -> Vec<u8> {
    let mut bytes = vec![0; 0x42c8];
    bytes[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    bytes
}

/// Base compact image with initialized `OnceLock` in `[1]` and `None` tags in
/// `[2.2]` and `[3.2]`, all collections empty.
fn sealed_empty_image() -> Vec<u8> {
    let mut image = compact_image();
    // [1] SealedHeader: state word +0x300 = 2 (cached).
    put_u64(&mut image, HYPER_EVM + 0x1b40 + 0x300, 2);
    // [2.2] and [3.2]: Option<SealedHeader> None niche tag = 2 at +0x00.
    put_u32(&mut image, HYPER_EVM + 0x1ec8, 2);
    put_u32(&mut image, HYPER_EVM + 0x2278, 2);
    image
}

fn put_u16(buf: &mut [u8], at: usize, val: u16) {
    buf[at..at + 2].copy_from_slice(&val.to_le_bytes());
}

fn put_u32(buf: &mut [u8], at: usize, val: u32) {
    buf[at..at + 4].copy_from_slice(&val.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, val: u64) {
    buf[at..at + 8].copy_from_slice(&val.to_le_bytes());
}

fn put_clock(buf: &mut [u8], at: usize, year: i32, ordinal: i32, flags: u32, secs: u32, frac: u32) {
    let date = (year << 13) | ((ordinal & 0x1ff) << 4) | (flags as i32 & 0xf);
    buf[at..at + 4].copy_from_slice(&date.to_le_bytes());
    buf[at + 4..at + 8].copy_from_slice(&secs.to_le_bytes());
    buf[at + 8..at + 12].copy_from_slice(&frac.to_le_bytes());
}

fn report(image: &[u8], allocs: &BTreeMap<u64, Vec<u8>>) -> Node115RootReport {
    let borrowed: BTreeMap<u64, &[u8]> = allocs.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    Node115RootReport::from_compact_exchange_with_allocations(image, HEIGHT, &borrowed).unwrap()
}

fn slot31(image: &[u8], allocs: &BTreeMap<u64, Vec<u8>>) -> Option<ReductionNode> {
    match report(image, allocs).slots().nth(31).unwrap().capture {
        Some(CaptureSlot::Value(node)) => Some(node.clone()),
        _ => None,
    }
}

fn leaf(bytes: &[u8]) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(bytes))
}

fn word(n: u64) -> ReductionNode {
    leaf(&n.to_le_bytes())
}

fn branch(rows: impl IntoIterator<Item = (u64, ReductionNode)>) -> ReductionNode {
    ReductionNode::Nested(
        rows.into_iter()
            .map(|(index, value)| ReductionRow { index, value })
            .collect(),
    )
}

fn stream_leaf(chunks: &[&[u8]]) -> ReductionNode {
    let mut h = Blake3Hasher::new();
    for c in chunks {
        h.update(c);
    }
    ReductionNode::Leaf(h.finalize())
}

fn expected_lthash_record(arr: &[u8; 0x800], w0: u64, w1: u64) -> ReductionNode {
    branch([
        (0, word(w0)),
        (1, word(w1)),
        (2, branch([(0, leaf(arr)), (1, word(0x800))])),
    ])
}

fn expected_empty_hyper_evm() -> ReductionNode {
    let zero_arr = [0u8; 0x800];
    let state = branch([
        (
            0,
            branch([
                (
                    0,
                    branch([
                        (0, expected_lthash_record(&zero_arr, 0, 0)),
                        (1, expected_lthash_record(&zero_arr, 0, 0)),
                        (2, expected_lthash_record(&zero_arr, 0, 0)),
                    ]),
                ),
                (1, word(1)),
            ]),
        ),
        (1, branch([(2, word(0))])),
    ]);
    let empty_queue = branch([
        (0, branch([(0, branch([(2, word(0))])), (1, word(0))])),
        (1, branch([(0, word(0)), (1, word(0))])),
        (2, branch([(1, word(0))])),
    ]);
    let empty_vec = branch([(1, word(0))]);
    branch([
        (0, state),
        (1, leaf(&[0u8; 32])),
        (2, empty_queue.clone()),
        (3, empty_queue),
        (4, leaf(&[0])),
        (5, empty_vec.clone()),
        (6, empty_vec.clone()),
        (7, leaf(&[0])),
        (8, empty_vec.clone()),
        (9, branch([(2, word(0))])),
        (10, leaf(&[0])),
        (11, leaf(&[0u8; 32])),
        (12, empty_vec),
        (13, branch([(1, word(0))])),
        (14, leaf(&[0])),
    ])
}

#[test]
fn zero_image_keeps_slot_31_missing_until_sealed_headers_are_initialized() {
    let empty = BTreeMap::new();
    // Raw all-zero compact image has uninitialized OnceLock (+0x300 == 0 != 2),
    // while slot 0 locus is complete across all 16/16 children.
    let raw = report(&compact_image(), &empty);
    assert!(raw.slots().nth(31).unwrap().capture.is_none());
    let missing_raw: Vec<_> = raw.missing_slots().map(|s| s.field).collect();
    assert_eq!(missing_raw, ["hyper_evm"]);

    // Initializing [1] +0x300 = 2 and setting [2.2]/[3.2] to None (tag 2)
    // supplies slot 31 -> all 59/59 Exchange root slots known!
    let sealed = sealed_empty_image();
    let rep = report(&sealed, &empty);
    let missing: Vec<_> = rep.missing_slots().map(|s| s.field).collect();
    assert!(missing.is_empty());
    assert!(rep.to_string().contains("59/59 slots present"));
    assert!(rep.compute_state_root().is_ok());
    assert_eq!(slot31(&sealed, &empty), Some(expected_empty_hyper_evm()));

    // Uninitializing any one of [1], [2.2], or [3.2] leaves slot 31 unknown.
    for mutate in [
        (|img: &mut Vec<u8>| put_u64(img, HYPER_EVM + 0x1b40 + 0x300, 0)) as fn(&mut Vec<u8>),
        |img| put_u64(img, HYPER_EVM + 0x1b40 + 0x300, 1),
        |img| put_u32(img, HYPER_EVM + 0x1ec8, 0),
        |img| put_u32(img, HYPER_EVM + 0x2278, 1),
    ] {
        let mut bad = sealed.clone();
        mutate(&mut bad);
        assert_eq!(slot31(&bad, &empty), None);
    }
}

fn make_event_row(
    q0: u64,
    a1: [u8; 20],
    a2: [u8; 20],
    h3: [u8; 32],
    a4: [u8; 20],
    opt: Option<([u8; 32], u32, u64, u64, u64, u64)>,
) -> [u8; 0xc0] {
    let mut row = [0u8; 0xc0];
    row[..32].copy_from_slice(&h3);
    put_u64(&mut row, 0x20, q0);
    row[0x80..0x80 + 20].copy_from_slice(&a1);
    row[0x94..0x94 + 20].copy_from_slice(&a2);
    row[0xa8..0xa8 + 20].copy_from_slice(&a4);
    if let Some((b32, u4, q2, q3, ptr, len)) = opt {
        let base = 0x28;
        put_u64(&mut row, base, 1); // nonzero niche -> Some
        put_u64(&mut row, base + 0x8, ptr);
        put_u64(&mut row, base + 0x10, len);
        row[base + 0x20..base + 0x40].copy_from_slice(&b32);
        put_u64(&mut row, base + 0x40, q2);
        put_u64(&mut row, base + 0x48, q3);
        put_u32(&mut row, base + 0x50, u4);
    }
    row
}

struct TxSpec {
    tag: u64,
    cache_off: usize,
    year: i32,
    ordinal: i32,
    flags: u32,
    secs: u32,
    frac: u32,
    unix: i64,
    hash: [u8; 32],
}

fn make_tx_row(spec: &TxSpec) -> [u8; 0x160] {
    let mut row = [0u8; 0x160];
    put_clock(&mut row, 0, spec.year, spec.ordinal, spec.flags, spec.secs, spec.frac);
    row[0x0c..0x10].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // unread clock padding
    let tx = &mut row[0x10..];
    put_u64(tx, 0, spec.tag);
    tx[spec.cache_off..spec.cache_off + 0x20].copy_from_slice(&spec.hash);
    put_u32(tx, spec.cache_off + 0x20, 0); // 0 = cached
    row
}

fn make_populated_ring_fixture() -> (Vec<u8>, BTreeMap<u64, Vec<u8>>, ReductionNode) {
    let mut image = sealed_empty_image();
    let mut allocs: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let base = HYPER_EVM;

    // [0.0] Three LtHash records (+0xf8, +0xa00, +0x1308) + unread gap noise.
    image[base..base + 0xf8].fill(0xaa);
    image[base + 0x908..base + 0xa00].fill(0xbb);
    image[base + 0x1210..base + 0x1308].fill(0xcc);
    image[base + 0x1b18..base + 0x1b20].fill(0xdd);

    let mut lthash_nodes = Vec::new();
    for (idx, &off) in [0xf8usize, 0xa00, 0x1308].iter().enumerate() {
        let mut arr = [0u8; 0x800];
        for (j, slot) in arr.iter_mut().enumerate() {
            *slot = ((idx as u8 + 1).wrapping_mul(37)).wrapping_add(j as u8);
        }
        let w0 = 0x1000_0000_0000_0001u64 + idx as u64 * 0x111;
        let w1 = 0x2000_0000_0000_0002u64 + idx as u64 * 0x222;
        image[base + off..base + off + 0x800].copy_from_slice(&arr);
        put_u64(&mut image, base + off + 0x800, w0);
        put_u64(&mut image, base + off + 0x808, w1);
        lthash_nodes.push((idx as u64, expected_lthash_record(&arr, w0, w1)));
    }

    // [0.1] Wrapped ring map B256 -> B256 (cap=4, head=3, len=2: slot 3 then slot 0).
    let (sk0, sv0) = ([0x11u8; 32], [0x21u8; 32]);
    let (sk1, sv1) = ([0x12u8; 32], [0x22u8; 32]);
    let mut state_ring = vec![0u8; 4 * 0x40];
    state_ring[3 * 0x40..3 * 0x40 + 32].copy_from_slice(&sk0);
    state_ring[3 * 0x40 + 0x20..3 * 0x40 + 0x40].copy_from_slice(&sv0);
    state_ring[..32].copy_from_slice(&sk1);
    state_ring[0x20..0x40].copy_from_slice(&sv1);
    allocs.insert(100, state_ring);
    put_u64(&mut image, base + 0x1b20, 4);
    put_u64(&mut image, base + 0x1b28, 100);
    put_u64(&mut image, base + 0x1b30, 3);
    put_u64(&mut image, base + 0x1b38, 2);

    let exp_state = branch([
        (0, branch([(0, branch(lthash_nodes)), (1, word(1))])),
        (
            1,
            branch([
                (0, stream_leaf(&[&sk0, &sk1])),
                (1, stream_leaf(&[&sv0, &sv1])),
                (2, word(2)),
            ]),
        ),
    ]);

    // [1] SealedHeader (+0x1b40): state = 2, cached 32B hash at +0x309.
    let latest_hash = [0x33u8; 32];
    image[base + 0x1b40..base + 0x1b40 + 0x300].fill(0xee); // unread header prefix
    put_u64(&mut image, base + 0x1b40 + 0x300, 2);
    image[base + 0x1b40 + 0x309..base + 0x1b40 + 0x329].copy_from_slice(&latest_hash);

    // [2] Queue 0 (+0x1ec8):
    //   [2.0.0] ring Address -> Vec<0x160B> with 2 users:
    //     user0: empty Vec (len=0)
    //     user1: 5 txs covering all 5 tags 0..=4!
    let (u0, u1) = ([0x41u8; 20], [0x42u8; 20]);
    let tx_specs = [
        TxSpec { tag: 0, cache_off: 0xe8, year: 2000, ordinal: 60, flags: 0xf, secs: 10, frac: 100, unix: 951_782_410, hash: [0x50; 32] },
        TxSpec { tag: 1, cache_off: 0xf8, year: 1970, ordinal: 1, flags: 0xf, secs: 20, frac: 200, unix: 20, hash: [0x51; 32] },
        TxSpec { tag: 2, cache_off: 0x108, year: 1969, ordinal: 365, flags: 0xf, secs: 1, frac: 300, unix: -86_399, hash: [0x52; 32] },
        TxSpec { tag: 3, cache_off: 0x128, year: 2000, ordinal: 60, flags: 0xf, secs: 86_399, frac: 400, unix: 951_868_799, hash: [0x53; 32] },
        TxSpec { tag: 4, cache_off: 0x118, year: 1970, ordinal: 1, flags: 0xf, secs: 0, frac: 500, unix: 0, hash: [0x54; 32] },
    ];
    let mut tx_vec_buf = Vec::new();
    let mut exp_tx_clocks = Vec::new();
    let mut exp_tx_hashes = Vec::new();
    for spec in &tx_specs {
        tx_vec_buf.extend_from_slice(&make_tx_row(spec));
        let mut c = [0u8; 12];
        c[..8].copy_from_slice(&spec.unix.to_le_bytes());
        c[8..].copy_from_slice(&spec.frac.to_le_bytes());
        exp_tx_clocks.extend_from_slice(&c);
        exp_tx_hashes.extend_from_slice(&spec.hash);
    }
    allocs.insert(201, tx_vec_buf);
    let mut tx_map_ring = vec![0u8; 2 * 0x30];
    // entry 0: u0 -> empty vec
    tx_map_ring[..20].copy_from_slice(&u0);
    // entry 1: u1 -> 5-tx vec (id=201)
    tx_map_ring[0x30..0x30 + 20].copy_from_slice(&u1);
    put_u64(&mut tx_map_ring, 0x30 + 0x18, 5);
    put_u64(&mut tx_map_ring, 0x30 + 0x20, 201);
    put_u64(&mut tx_map_ring, 0x30 + 0x28, 5);
    allocs.insert(200, tx_map_ring);

    let q0 = base + 0x1ec8;
    put_u64(&mut image, q0 + 0x378, 2);
    put_u64(&mut image, q0 + 0x380, 200);
    put_u64(&mut image, q0 + 0x388, 0);
    put_u64(&mut image, q0 + 0x390, 2);
    put_u64(&mut image, q0 + 0x398, 0x7777);
    // [2.1] pair at +0x3a0: child 0 = +0x08, child 1 = +0x00.
    put_u64(&mut image, q0 + 0x3a0, 0xaaaa_1111);
    put_u64(&mut image, q0 + 0x3a8, 0xbbbb_2222);
    // [2.2] Option<SealedHeader> = Some (tag 0 != 2, state +0x300 = 2).
    let q0_hdr_hash = [0x66u8; 32];
    put_u32(&mut image, q0, 0);
    put_u64(&mut image, q0 + 0x300, 2);
    image[q0 + 0x309..q0 + 0x329].copy_from_slice(&q0_hdr_hash);

    let mut tx_lens = Vec::new();
    tx_lens.extend_from_slice(&0u64.to_le_bytes());
    tx_lens.extend_from_slice(&5u64.to_le_bytes());
    let exp_q0 = branch([
        (
            0,
            branch([
                (
                    0,
                    branch([
                        (0, stream_leaf(&[&u0, &u1])),
                        (
                            1,
                            branch([
                                (
                                    0,
                                    branch([(0, leaf(&exp_tx_clocks)), (1, leaf(&exp_tx_hashes))]),
                                ),
                                (1, leaf(&tx_lens)),
                            ]),
                        ),
                        (2, word(2)),
                    ]),
                ),
                (1, word(0x7777)),
            ]),
        ),
        (1, branch([(0, word(0xbbbb_2222)), (1, word(0xaaaa_1111))])),
        (2, branch([(0, leaf(&q0_hdr_hash)), (1, word(1))])),
    ]);

    // [3] Queue 1 (+0x2278): empty map, distinct counter/pair, Option = None (tag 2).
    let q1 = base + 0x2278;
    put_u64(&mut image, q1 + 0x398, 0x8888);
    put_u64(&mut image, q1 + 0x3a0, 0xcccc_3333);
    put_u64(&mut image, q1 + 0x3a8, 0xdddd_4444);
    let exp_q1 = branch([
        (0, branch([(0, branch([(2, word(0))])), (1, word(0x8888))])),
        (1, branch([(0, word(0xdddd_4444)), (1, word(0xcccc_3333))])),
        (2, branch([(1, word(0))])),
    ]);

    // [4, 7, 10, 14] bools = [1, 0, 1, 0].
    image[base + 0x26d0] = 1;
    image[base + 0x26d1] = 0;
    image[base + 0x26d2] = 1;
    image[base + 0x26d3] = 0;

    // [5] Vec<(B256, Address)> (2 rows, stride 0x38).
    let (p5_h0, p5_a0) = ([0x71u8; 32], [0x72u8; 20]);
    let (p5_h1, p5_a1) = ([0x73u8; 32], [0x74u8; 20]);
    let mut pair_vec_buf = vec![0x99u8; 2 * 0x38]; // nonzero tail padding
    pair_vec_buf[..32].copy_from_slice(&p5_h0);
    pair_vec_buf[0x20..0x34].copy_from_slice(&p5_a0);
    pair_vec_buf[0x38..0x38 + 32].copy_from_slice(&p5_h1);
    pair_vec_buf[0x38 + 0x20..0x38 + 0x34].copy_from_slice(&p5_a1);
    allocs.insert(500, pair_vec_buf);
    put_u64(&mut image, base + 0x2628, 2);
    put_u64(&mut image, base + 0x2630, 500);
    put_u64(&mut image, base + 0x2638, 2);
    let exp_pair_vec = branch([
        (
            0,
            branch([
                (0, stream_leaf(&[&p5_h0, &p5_h1])),
                (1, stream_leaf(&[&p5_a0, &p5_a1])),
            ]),
        ),
        (1, word(2)),
    ]);

    // [6] Vec<0xc0B>: row 0 Option = None, row 1 Option = Some (non-UTF-8 Bytes).
    let raw_bin = [0xffu8, 0x00, 0xfe, 0xab];
    allocs.insert(601, raw_bin.to_vec());
    let e6_0 = make_event_row(10, [0x81; 20], [0x82; 20], [0x83; 32], [0x84; 20], None);
    let e6_1 = make_event_row(
        20,
        [0x85; 20],
        [0x86; 20],
        [0x87; 32],
        [0x88; 20],
        Some(([0x89; 32], 0x1234_5678, 30, 40, 601, raw_bin.len() as u64)),
    );
    let mut ev_vec_buf = Vec::new();
    ev_vec_buf.extend_from_slice(&e6_0);
    ev_vec_buf.extend_from_slice(&e6_1);
    allocs.insert(600, ev_vec_buf);
    put_u64(&mut image, base + 0x2640, 2);
    put_u64(&mut image, base + 0x2648, 600);
    put_u64(&mut image, base + 0x2650, 2);
    let exp_ev_vec = branch([
        (
            0,
            branch([
                (0, stream_leaf(&[&10u64.to_le_bytes(), &20u64.to_le_bytes()])),
                (1, stream_leaf(&[&[0x81; 20], &[0x85; 20]])),
                (2, stream_leaf(&[&[0x82; 20], &[0x86; 20]])),
                (3, stream_leaf(&[&[0x83; 32], &[0x87; 32]])),
                (4, stream_leaf(&[&[0x84; 20], &[0x88; 20]])),
                (
                    5,
                    branch([
                        (
                            0,
                            branch([
                                (0, leaf(&[0x89; 32])),
                                (1, leaf(&0x1234_5678u32.to_le_bytes())),
                                (2, word(30)),
                                (3, word(40)),
                                (4, stream_leaf(&[&(raw_bin.len() as u64).to_le_bytes(), &raw_bin])),
                            ]),
                        ),
                        (1, stream_leaf(&[&0u64.to_le_bytes(), &1u64.to_le_bytes()])),
                    ]),
                ),
            ]),
        ),
        (1, word(2)),
    ]);

    // [8] 2-level BTreeSet<(u8, u64)> (height 1 root + 2 leaves = 3 elements).
    // In-order: leaf 801 (1, 100), root 800 (2, 200), leaf 802 (3, 300).
    let mut left_leaf = vec![0x55u8; 0xc0]; // nonzero padding in key[1..8]
    left_leaf[0] = 1;
    put_u64(&mut left_leaf, 8, 100);
    put_u64(&mut left_leaf, 0xb0, 800);
    put_u16(&mut left_leaf, 0xb8, 0);
    put_u16(&mut left_leaf, 0xba, 1);

    let mut right_leaf = vec![0x66u8; 0xc0];
    right_leaf[0] = 3;
    put_u64(&mut right_leaf, 8, 300);
    put_u64(&mut right_leaf, 0xb0, 800);
    put_u16(&mut right_leaf, 0xb8, 1);
    put_u16(&mut right_leaf, 0xba, 1);

    let mut root_node = vec![0x77u8; 0xc0 + 16];
    root_node[0] = 2;
    put_u64(&mut root_node, 8, 200);
    put_u64(&mut root_node, 0xb0, 0);
    put_u16(&mut root_node, 0xb8, 0);
    put_u16(&mut root_node, 0xba, 1);
    put_u64(&mut root_node, 0xc0, 801);
    put_u64(&mut root_node, 0xc8, 802);

    allocs.insert(800, root_node);
    allocs.insert(801, left_leaf);
    allocs.insert(802, right_leaf);
    put_u64(&mut image, base + 0x2698, 800);
    put_u64(&mut image, base + 0x26a0, 1);
    put_u64(&mut image, base + 0x26a8, 3);
    let exp_set = branch([
        (
            0,
            branch([
                (0, leaf(&[1, 2, 3])),
                (
                    1,
                    stream_leaf(&[
                        &100u64.to_le_bytes(),
                        &200u64.to_le_bytes(),
                        &300u64.to_le_bytes(),
                    ]),
                ),
            ]),
        ),
        (1, word(3)),
    ]);

    // [9] Wrapped ring Address -> qword-and-unit (cap=4, head=3, len=2).
    let (wa0, wv0) = ([0x91u8; 20], 1111u64);
    let (wa1, wv1) = ([0x92u8; 20], 2222u64);
    let mut wei_ring = vec![0u8; 4 * 0x20];
    wei_ring[3 * 0x20..3 * 0x20 + 20].copy_from_slice(&wa0);
    put_u64(&mut wei_ring, 3 * 0x20 + 0x18, wv0);
    wei_ring[..20].copy_from_slice(&wa1);
    put_u64(&mut wei_ring, 0x18, wv1);
    allocs.insert(900, wei_ring);
    put_u64(&mut image, base + 0x2678, 4);
    put_u64(&mut image, base + 0x2680, 900);
    put_u64(&mut image, base + 0x2688, 3);
    put_u64(&mut image, base + 0x2690, 2);
    let exp_wei = branch([
        (0, stream_leaf(&[&wa0, &wa1])),
        (
            1,
            branch([
                (0, stream_leaf(&[&wv0.to_le_bytes(), &wv1.to_le_bytes()])),
                (1, leaf(&[])),
            ]),
        ),
        (2, word(2)),
    ]);

    // [11] Raw 32-byte leaf.
    let hash32 = [0xb5u8; 32];
    image[base + 0x26b0..base + 0x26d0].copy_from_slice(&hash32);

    // [12] Wrapped VecDeque<0xc0B> (cap=4, head=3, len=2: slot 3 then slot 0).
    let d12_bin = [0x01u8, 0x02, 0x03];
    allocs.insert(1201, d12_bin.to_vec());
    let d12_0 = make_event_row(
        50,
        [0xc1; 20],
        [0xc2; 20],
        [0xc3; 32],
        [0xc4; 20],
        Some(([0xc5; 32], 1, 51, 52, 0, 0)), // empty Bytes needs no buffer
    );
    let d12_1 = make_event_row(
        60,
        [0xd1; 20],
        [0xd2; 20],
        [0xd3; 32],
        [0xd4; 20],
        Some(([0xd5; 32], 2, 61, 62, 1201, d12_bin.len() as u64)),
    );
    let mut dq_buf = vec![0u8; 4 * 0xc0];
    dq_buf[3 * 0xc0..4 * 0xc0].copy_from_slice(&d12_0);
    dq_buf[..0xc0].copy_from_slice(&d12_1);
    allocs.insert(1200, dq_buf);
    put_u64(&mut image, base + 0x2658, 4);
    put_u64(&mut image, base + 0x2660, 1200);
    put_u64(&mut image, base + 0x2668, 3);
    put_u64(&mut image, base + 0x2670, 2);
    let exp_deque = branch([
        (
            0,
            branch([
                (0, stream_leaf(&[&50u64.to_le_bytes(), &60u64.to_le_bytes()])),
                (1, stream_leaf(&[&[0xc1; 20], &[0xd1; 20]])),
                (2, stream_leaf(&[&[0xc2; 20], &[0xd2; 20]])),
                (3, stream_leaf(&[&[0xc3; 32], &[0xd3; 32]])),
                (4, stream_leaf(&[&[0xc4; 20], &[0xd4; 20]])),
                (
                    5,
                    branch([
                        (
                            0,
                            branch([
                                (0, stream_leaf(&[&[0xc5; 32], &[0xd5; 32]])),
                                (1, stream_leaf(&[&1u32.to_le_bytes(), &2u32.to_le_bytes()])),
                                (2, stream_leaf(&[&51u64.to_le_bytes(), &61u64.to_le_bytes()])),
                                (3, stream_leaf(&[&52u64.to_le_bytes(), &62u64.to_le_bytes()])),
                                (
                                    4,
                                    stream_leaf(&[
                                        &0u64.to_le_bytes(),
                                        &(d12_bin.len() as u64).to_le_bytes(),
                                        &d12_bin,
                                    ]),
                                ),
                            ]),
                        ),
                        (1, stream_leaf(&[&1u64.to_le_bytes(), &1u64.to_le_bytes()])),
                    ]),
                ),
            ]),
        ),
        (1, word(2)),
    ]);

    // [13] Option<u64> = Some(0xdead_beef_cafe_babe).
    put_u32(&mut image, base + 0x1eb8, 1);
    put_u64(&mut image, base + 0x1ec0, 0xdead_beef_cafe_babe);
    let exp_opt_word = branch([(0, word(0xdead_beef_cafe_babe)), (1, word(1))]);

    let expected = branch([
        (0, exp_state),
        (1, leaf(&latest_hash)),
        (2, exp_q0),
        (3, exp_q1),
        (4, leaf(&[1])),
        (5, exp_pair_vec),
        (6, exp_ev_vec),
        (7, leaf(&[0])),
        (8, exp_set),
        (9, exp_wei),
        (10, leaf(&[1])),
        (11, leaf(&hash32)),
        (12, exp_deque),
        (13, exp_opt_word),
        (14, leaf(&[0])),
    ]);
    (image, allocs, expected)
}

#[test]
fn populated_hyper_evm_ring_arms_cover_all_fifteen_children() {
    let (mut image, allocs, expected) = make_populated_ring_fixture();
    let got = slot31(&image, &allocs).expect("populated hyper_evm should be known");
    assert_eq!(got, expected);

    // Mutating unread gaps inside [0] state and [1] SealedHeader prefix does
    // not change slot 31.
    let base = HYPER_EVM;
    image[base + 0x40] ^= 0xff;
    image[base + 0x950] ^= 0xff;
    image[base + 0x1250] ^= 0xff;
    image[base + 0x1b40 + 0x10] ^= 0xff;
    assert_eq!(slot31(&image, &allocs), Some(expected));
}

#[test]
fn tree_backed_maps_match_equivalent_ring_maps() {
    let (mut image, mut allocs, expected) = make_populated_ring_fixture();
    let base = HYPER_EVM;

    // Replace [0.1] B256->B256 map with a height-0 tree node (and test height-1 below).
    // Layout: parent +0x2c0, keys +0x0 (32B), values +0x160 (32B), parent_idx +0x2c8, len +0x2ca, edges +0x2d0.
    let mut s_root = vec![0u8; 0x2d0];
    s_root[..32].copy_from_slice(&[0x11u8; 32]);
    s_root[32..64].copy_from_slice(&[0x12u8; 32]);
    s_root[0x160..0x180].copy_from_slice(&[0x21u8; 32]);
    s_root[0x180..0x1a0].copy_from_slice(&[0x22u8; 32]);
    put_u64(&mut s_root, 0x2c0, 0);
    put_u16(&mut s_root, 0x2ca, 2);
    allocs.insert(3000, s_root);
    put_u64(&mut image, base + 0x1b20, 1 << 63);
    put_u64(&mut image, base + 0x1b28, 3000);
    put_u64(&mut image, base + 0x1b30, 0);
    put_u64(&mut image, base + 0x1b38, 2);

    // Replace [2.0.0] Address -> Vec<0x160B> map with a height-0 tree node.
    // Layout: parent +0x0, values +0x8 (24B), keys +0x110 (20B), parent_idx +0x1ec, len +0x1ee, edges +0x1f0.
    let mut tx_node = vec![0u8; 0x1f0];
    tx_node[0x110..0x110 + 20].copy_from_slice(&[0x41u8; 20]);
    tx_node[0x110 + 20..0x110 + 40].copy_from_slice(&[0x42u8; 20]);
    // value 0 (+0x8): empty vec; value 1 (+0x20): cap=5, ptr=201, len=5.
    put_u64(&mut tx_node, 0x8 + 24, 5);
    put_u64(&mut tx_node, 0x8 + 24 + 8, 201);
    put_u64(&mut tx_node, 0x8 + 24 + 16, 5);
    put_u16(&mut tx_node, 0x1ee, 2);
    allocs.insert(3100, tx_node);
    put_u64(&mut image, base + 0x1ec8 + 0x378, 1 << 63);
    put_u64(&mut image, base + 0x1ec8 + 0x380, 3100);
    put_u64(&mut image, base + 0x1ec8 + 0x388, 0);
    put_u64(&mut image, base + 0x1ec8 + 0x390, 2);

    // Replace [9] Address -> qword-and-unit map with a height-0 tree node.
    // Layout: parent +0x0, values +0x8 (8B), keys +0x60 (20B), len +0x13e, edges +0x140.
    let mut wei_node = vec![0u8; 0x140];
    wei_node[0x60..0x60 + 20].copy_from_slice(&[0x91u8; 20]);
    wei_node[0x60 + 20..0x60 + 40].copy_from_slice(&[0x92u8; 20]);
    put_u64(&mut wei_node, 0x8, 1111);
    put_u64(&mut wei_node, 0x10, 2222);
    put_u16(&mut wei_node, 0x13e, 2);
    allocs.insert(3200, wei_node);
    put_u64(&mut image, base + 0x2678, 1 << 63);
    put_u64(&mut image, base + 0x2680, 3200);
    put_u64(&mut image, base + 0x2688, 0);
    put_u64(&mut image, base + 0x2690, 2);

    assert_eq!(slot31(&image, &allocs), Some(expected));

    // Also verify a height-1 multi-node B-tree for [0.1] (root 3010 + leaves 3011, 3012)
    // produces the exact same root as an equivalent 3-entry ring.
    let (k0, v0) = ([0x01u8; 32], [0xa1u8; 32]);
    let (k1, v1) = ([0x02u8; 32], [0xa2u8; 32]);
    let (k2, v2) = ([0x03u8; 32], [0xa3u8; 32]);

    let mut ring_img = sealed_empty_image();
    let mut ring_allocs = BTreeMap::new();
    let mut rbuf = vec![0u8; 4 * 0x40];
    for (slot_idx, (k, v)) in [(3usize, (k0, v0)), (0, (k1, v1)), (1, (k2, v2))] {
        rbuf[slot_idx * 0x40..slot_idx * 0x40 + 32].copy_from_slice(&k);
        rbuf[slot_idx * 0x40 + 0x20..slot_idx * 0x40 + 0x40].copy_from_slice(&v);
    }
    ring_allocs.insert(4000, rbuf);
    put_u64(&mut ring_img, base + 0x1b20, 4);
    put_u64(&mut ring_img, base + 0x1b28, 4000);
    put_u64(&mut ring_img, base + 0x1b30, 3);
    put_u64(&mut ring_img, base + 0x1b38, 3);

    let mut tree_img = sealed_empty_image();
    let mut tree_allocs = BTreeMap::new();
    let mut n_left = vec![0u8; 0x2d0];
    n_left[..32].copy_from_slice(&k0);
    n_left[0x160..0x180].copy_from_slice(&v0);
    put_u64(&mut n_left, 0x2c0, 3010);
    put_u16(&mut n_left, 0x2c8, 0);
    put_u16(&mut n_left, 0x2ca, 1);

    let mut n_right = vec![0u8; 0x2d0];
    n_right[..32].copy_from_slice(&k2);
    n_right[0x160..0x180].copy_from_slice(&v2);
    put_u64(&mut n_right, 0x2c0, 3010);
    put_u16(&mut n_right, 0x2c8, 1);
    put_u16(&mut n_right, 0x2ca, 1);

    let mut n_root = vec![0u8; 0x2d0 + 16];
    n_root[..32].copy_from_slice(&k1);
    n_root[0x160..0x180].copy_from_slice(&v1);
    put_u64(&mut n_root, 0x2c0, 0);
    put_u16(&mut n_root, 0x2ca, 1);
    put_u64(&mut n_root, 0x2d0, 3011);
    put_u64(&mut n_root, 0x2d8, 3012);

    tree_allocs.insert(3010, n_root);
    tree_allocs.insert(3011, n_left);
    tree_allocs.insert(3012, n_right);
    put_u64(&mut tree_img, base + 0x1b20, 1 << 63);
    put_u64(&mut tree_img, base + 0x1b28, 3010);
    put_u64(&mut tree_img, base + 0x1b30, 1);
    put_u64(&mut tree_img, base + 0x1b38, 3);

    assert_eq!(slot31(&tree_img, &tree_allocs), slot31(&ring_img, &ring_allocs));
}

#[test]
fn local_admission_rejects_uninitialized_caches_and_corrupt_containers() {
    let (image, allocs, _) = make_populated_ring_fixture();
    let base = HYPER_EVM;

    type MutFn = Box<dyn Fn(&mut Vec<u8>, &mut BTreeMap<u64, Vec<u8>>)>;
    let cases: Vec<(&str, MutFn)> = vec![
        (
            "uninitialized [1] SealedHeader",
            Box::new(move |img, _| put_u64(img, base + 0x1b40 + 0x300, 0)),
        ),
        (
            "uninitialized [2.2] Some SealedHeader",
            Box::new(move |img, _| put_u64(img, base + 0x1ec8 + 0x300, 1)),
        ),
        (
            "invalid Tx enum tag 5",
            Box::new(|_, a| put_u64(a.get_mut(&201).unwrap(), 0x10, 5)),
        ),
        (
            "uninitialized Tx OnceLock state on tag 0",
            Box::new(|_, a| put_u32(a.get_mut(&201).unwrap(), 0x10 + 0xe8 + 0x20, 1)),
        ),
        (
            "uninitialized Tx OnceLock state on tag 3",
            Box::new(|_, a| put_u32(a.get_mut(&201).unwrap(), 3 * 0x160 + 0x10 + 0x128 + 0x20, 2)),
        ),
        (
            "invalid bool byte 2",
            Box::new(move |img, _| img[base + 0x26d2] = 2),
        ),
        (
            "invalid [13] Option<u64> tag 2",
            Box::new(move |img, _| put_u32(img, base + 0x1eb8, 2)),
        ),
        (
            "missing [5] Vec buffer",
            Box::new(|_, a| {
                a.remove(&500);
            }),
        ),
        (
            "missing [6] Bytes payload buffer",
            Box::new(|_, a| {
                a.remove(&601);
            }),
        ),
        (
            "invalid [12] VecDeque len > cap",
            Box::new(move |img, _| put_u64(img, base + 0x2670, 5)),
        ),
        (
            "duplicate [8] BTreeSet key",
            Box::new(|_, a| {
                let leaf = a.get_mut(&802).unwrap();
                leaf[0] = 2;
                put_u64(leaf, 8, 200);
            }),
        ),
        (
            "bad [8] BTreeSet parent edge",
            Box::new(|_, a| put_u16(a.get_mut(&802).unwrap(), 0xb8, 0)),
        ),
    ];

    for (name, f) in cases {
        let mut img = image.clone();
        let mut a = allocs.clone();
        f(&mut img, &mut a);
        let rep = report(&img, &a);
        assert!(rep.slots().nth(31).unwrap().capture.is_none(), "{name}");
        let missing: Vec<_> = rep.missing_slots().map(|s| s.field).collect();
        assert_eq!(missing, ["hyper_evm"], "{name}");
    }
}
