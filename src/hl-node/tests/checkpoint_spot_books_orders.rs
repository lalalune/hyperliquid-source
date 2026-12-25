//! Integration tests for #115 compact Slot 2 (`spot_books`) and Slot 1 (`perp_dexs`)
//! order record readers (`0x5aba080`/`0x59689e0`, `0x4da1060`/`0x59d7fe0`, and
//! multi-height `BTreeSet<u64>` `0x5330270`), pinned against offline `#115` ELF
//! execution (`RE-009-i11359-compact-spot-books-orders`).

use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{CaptureSlot, ReductionNode, compute_reduction_tree_root};
use std::collections::BTreeMap;

const NICHE_NONE: u64 = 1 << 63;

/// Exact 32-byte BLAKE3 reduction root produced by `#115` `0x5aba6e0` (Slot 2)
/// on the populated order + inner-account-map + height-1 `BTreeSet<u64>` fixture.
const PINNED_SLOT2_FULL_ROOT: &str =
    "1bc01bc22c4dc8155048591ae221368bd689023aead91de643066b4112b492f8";

fn hex32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn compact_image() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x42c8];
    bytes[0x28..0x30].copy_from_slice(&41u64.to_le_bytes());
    bytes
}

fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_vec(buf: &mut [u8], at: usize, cap: u64, id: u64, len: u64) {
    put_u64(buf, at, cap);
    put_u64(buf, at + 8, id);
    put_u64(buf, at + 16, len);
}

fn put_map(buf: &mut [u8], at: usize, cap: u64, id: u64, head: u64, len: u64) {
    put_u64(buf, at, cap);
    put_u64(buf, at + 8, id);
    put_u64(buf, at + 16, head);
    put_u64(buf, at + 24, len);
}

#[allow(clippy::too_many_arguments)]
fn build_order_core(
    opt0_some: bool,
    flag: u8,
    vec_id: Option<(u64, usize)>,
    opt_a: Option<u64>,
    opt_b: Option<u64>,
    tif_tag: u64,
    tif_val: u64,
    cloid: Option<[u8; 16]>,
    builder_vec_id: Option<(u64, usize)>,
    side: u8,
    sz: u64,
    px: u64,
) -> [u8; 184] {
    let mut buf = [0u8; 184];
    if opt0_some {
        put_u32(&mut buf, 0x00, 1);
        put_u64(&mut buf, 0x08, 777);
    }
    if let Some(a) = opt_a {
        put_u32(&mut buf, 0x10, 1);
        put_u64(&mut buf, 0x18, a);
    }
    if let Some(b) = opt_b {
        put_u32(&mut buf, 0x20, 1);
        put_u64(&mut buf, 0x28, b);
    }
    if let Some((id, len)) = vec_id {
        put_vec(&mut buf, 0x30, len as u64, id, len as u64);
    }
    put_u64(&mut buf, 0x48, tif_tag);
    put_u64(&mut buf, 0x50, tif_val);
    if let Some((id, len)) = builder_vec_id {
        put_vec(&mut buf, 0x58, len as u64, id, len as u64);
        put_u64(&mut buf, 0x70, 999);
        buf[0x78..0x8c].fill(0xaa);
    } else {
        put_u64(&mut buf, 0x58, NICHE_NONE);
    }
    put_u64(&mut buf, 0x90, sz);
    put_u64(&mut buf, 0x98, px);
    buf[0xa0] = flag;
    if let Some(c) = cloid {
        buf[0xa1] = 1;
        buf[0xa2..0xb2].copy_from_slice(&c);
    }
    buf[0xb2] = side;
    buf
}

fn slot_root_hex(report: &Node115RootReport, slot_index: usize) -> String {
    let slot = report.slots().nth(slot_index).unwrap();
    let Some(CaptureSlot::Value(ReductionNode::Nested(rows))) = slot.capture else {
        panic!("expected nested capture at slot {slot_index}: {slot:?}");
    };
    hex32(&compute_reduction_tree_root(rows).unwrap())
}

fn build_pinned_slot2_fixture() -> (Vec<u8>, BTreeMap<u64, Vec<u8>>) {
    let mut image = compact_image();
    put_vec(&mut image, 0x3ad8, 1, 1, 1);

    let mut allocs: BTreeMap<u64, Vec<u8>> = BTreeMap::new();

    // Shared Vec<u64> (101, 102) and Builder Vec<32B> (qword 888, addr [0xbb; 20])
    let mut v1 = Vec::new();
    v1.extend_from_slice(&101u64.to_le_bytes());
    v1.extend_from_slice(&102u64.to_le_bytes());
    let mut b1 = vec![0u8; 32];
    put_u64(&mut b1, 0, 888);
    b1[8..28].fill(0xbb);

    allocs.insert(101, v1.clone());
    allocs.insert(102, b1.clone());
    allocs.insert(103, v1.clone());
    allocs.insert(201, v1);
    allocs.insert(202, b1);

    let cloid: [u8; 16] = std::array::from_fn(|i| (i + 1) as u8);

    // 272B history vector: e0 (tag 0) + e1 (tag 1)
    let mut elems = vec![0u8; 544];
    put_u32(&mut elems, 0, 2);
    put_u64(&mut elems, 8, 0x1122_3344_5566_7788);

    let e1 = &mut elems[272..544];
    put_u32(e1, 0, 1);
    put_u64(e1, 8, 42);
    put_u32(e1, 0x10, 0);
    let core1 = build_order_core(
        true,
        1,
        Some((101, 2)),
        Some(201),
        None,
        9,
        301,
        Some(cloid),
        Some((102, 1)),
        1,
        900,
        500,
    );
    e1[0x20..0xd8].copy_from_slice(&core1);
    put_u32(e1, 0xd8, 1);
    put_u32(e1, 0xdc, 0x1234_5678);
    put_u64(e1, 0xe0, 501);
    put_u64(e1, 0xe8, 502);
    put_u64(e1, 0xf0, 503);
    e1[0xf8..0x10c].fill(0xcc);
    e1[0x10c] = 1;
    e1[0x10d] = 3;
    allocs.insert(2, elems);

    // 224B inner account map: r0 (key=10, tag 0) + r1 (key=20, tag 1)
    let mut inner = vec![0u8; 448];
    let r0 = &mut inner[0..224];
    put_u64(r0, 0, 10);
    put_u32(r0, 8, 2);
    let core_r0 = build_order_core(false, 1, Some((103, 2)), None, Some(202), 4, 301, None, None, 0, 900, 500);
    r0[16..16 + 184].copy_from_slice(&core_r0);
    put_u64(r0, 16 + 0xb8, 601);
    r0[16 + 0xc0] = 1;
    r0[16 + 0xc1] = 1;

    let r1 = &mut inner[224..448];
    put_u64(r1, 0, 20);
    let core_r1 = build_order_core(
        true,
        1,
        Some((201, 2)),
        Some(201),
        None,
        9,
        301,
        Some(cloid),
        Some((202, 1)),
        1,
        900,
        500,
    );
    r1[8..8 + 184].copy_from_slice(&core_r1);
    put_u32(r1, 8 + 0xb8, 1);
    put_u64(r1, 8 + 0xc0, 701);
    put_u64(r1, 8 + 0xc8, 702);
    put_u64(r1, 8 + 0xd0, 0);
    allocs.insert(4, inner);

    // Height-1 3-node BTreeSet<u64> (root=5, left=6, right=7; keys 100, 200, 300)
    let mut leaf_l = vec![0u8; 0x68];
    put_u64(&mut leaf_l, 0, 5);
    put_u64(&mut leaf_l, 8, 100);
    put_u16(&mut leaf_l, 0x60, 0);
    put_u16(&mut leaf_l, 0x62, 1);

    let mut leaf_r = vec![0u8; 0x68];
    put_u64(&mut leaf_r, 0, 5);
    put_u64(&mut leaf_r, 8, 300);
    put_u16(&mut leaf_r, 0x60, 1);
    put_u16(&mut leaf_r, 0x62, 1);

    let mut root_node = vec![0u8; 0x78];
    put_u64(&mut root_node, 0, 0);
    put_u64(&mut root_node, 8, 200);
    put_u16(&mut root_node, 0x60, 0);
    put_u16(&mut root_node, 0x62, 1);
    put_u64(&mut root_node, 0x68, 6);
    put_u64(&mut root_node, 0x70, 7);

    allocs.insert(5, root_node);
    allocs.insert(6, leaf_l);
    allocs.insert(7, leaf_r);

    let mut acct = vec![0u8; 112];
    acct[..20].fill(0x32);
    put_map(&mut acct, 56, 2, 4, 0, 2);
    put_vec(&mut acct, 88, 5, 1, 3);
    allocs.insert(3, acct);

    let mut book = vec![0u8; 288];
    put_vec(&mut book, 128, 2, 2, 2);
    put_map(&mut book, 232, 1, 3, 0, 1);
    allocs.insert(1, book);

    (image, allocs)
}

fn inspect(image: &[u8], allocs: &BTreeMap<u64, Vec<u8>>) -> Node115RootReport {
    let borrowed: BTreeMap<u64, &[u8]> = allocs.iter().map(|(&k, v)| (k, v.as_slice())).collect();
    Node115RootReport::from_compact_exchange_with_allocations(image, 41, &borrowed).unwrap()
}

#[test]
fn spot_books_orders_and_multi_height_set_match_pinned_node115_root() {
    let (image, allocs) = build_pinned_slot2_fixture();
    let report = inspect(&image, &allocs);
    assert_eq!(report.missing_slots().count(), 0);
    assert_eq!(slot_root_hex(&report, 2), PINNED_SLOT2_FULL_ROOT);
    assert!(report.compute_state_root().is_ok());

    // Also attach the same 288B book & a height-1 BTreeSet<u64> inside Slot 1 (`perp_dexs`)
    // using distinct allocation IDs so both slots 1 and 2 materialize 59/59 concurrently.
    let mut image2 = image.clone();
    let mut allocs2 = allocs.clone();
    // Remap a second copy of the book under perp_dexs (IDs + 1000).
    let mut dex = vec![0u8; 512];
    put_vec(&mut dex, 0, 1, 1001, 1);
    // perp_dexs parameters BTreeSet<u64> at +24+336 = +360 (root=1005, height=1, count=3)
    put_vec(&mut dex, 360, 1005, 1, 3);

    let mut book2 = vec![0u8; 288];
    put_vec(&mut book2, 128, 2, 1002, 2);
    put_map(&mut book2, 232, 1, 1003, 0, 1);
    let mut elems2 = allocs[&2].clone();
    // Update embedded Vec IDs inside e1
    put_vec(&mut elems2[272..544], 0x20 + 0x30, 2, 1101, 2);
    put_vec(&mut elems2[272..544], 0x20 + 0x58, 1, 1102, 1);
    let mut inner2 = allocs[&4].clone();
    put_vec(&mut inner2[0..224], 16 + 0x30, 2, 1103, 2);
    put_vec(&mut inner2[224..448], 8 + 0x30, 2, 1201, 2);
    put_vec(&mut inner2[224..448], 8 + 0x58, 1, 1202, 1);
    let mut acct2 = vec![0u8; 112];
    acct2[..20].fill(0x32);
    put_map(&mut acct2, 56, 2, 1004, 0, 2);
    put_vec(&mut acct2, 88, 1015, 1, 3);

    let make_tree = |root_id: u64, l_id: u64, r_id: u64, map: &mut BTreeMap<u64, Vec<u8>>| {
        let mut l = vec![0u8; 0x68];
        put_u64(&mut l, 0, root_id);
        put_u64(&mut l, 8, 100);
        put_u16(&mut l, 0x60, 0);
        put_u16(&mut l, 0x62, 1);
        let mut r = vec![0u8; 0x68];
        put_u64(&mut r, 0, root_id);
        put_u64(&mut r, 8, 300);
        put_u16(&mut r, 0x60, 1);
        put_u16(&mut r, 0x62, 1);
        let mut root = vec![0u8; 0x78];
        put_u64(&mut root, 8, 200);
        put_u16(&mut root, 0x62, 1);
        put_u64(&mut root, 0x68, l_id);
        put_u64(&mut root, 0x70, r_id);
        map.insert(root_id, root);
        map.insert(l_id, l);
        map.insert(r_id, r);
    };
    make_tree(1005, 1006, 1007, &mut allocs2);
    make_tree(1015, 1016, 1017, &mut allocs2);

    allocs2.insert(1000, dex);
    allocs2.insert(1001, book2);
    allocs2.insert(1002, elems2);
    allocs2.insert(1003, acct2);
    allocs2.insert(1004, inner2);
    allocs2.insert(1101, allocs[&101].clone());
    allocs2.insert(1102, allocs[&102].clone());
    allocs2.insert(1103, allocs[&103].clone());
    allocs2.insert(1201, allocs[&201].clone());
    allocs2.insert(1202, allocs[&202].clone());
    put_vec(&mut image2, 0x3ac0, 1, 1000, 1);

    let report2 = inspect(&image2, &allocs2);
    assert_eq!(report2.missing_slots().count(), 0);
    assert_eq!(slot_root_hex(&report2, 2), PINNED_SLOT2_FULL_ROOT);
    assert!(report2.compute_state_root().is_ok());
}

#[test]
fn spot_books_orders_negative_controls_isolate_slot2() {
    let (image, base) = build_pinned_slot2_fixture();

    let assert_slot2_missing = |allocs: &BTreeMap<u64, Vec<u8>>, label: &str| {
        let report = inspect(&image, allocs);
        let missing: Vec<_> = report.missing_slots().map(|s| s.index).collect();
        assert_eq!(missing, vec![2], "control {label}");
        assert!(report.compute_state_root().is_err(), "control {label}");
    };

    // 1. Invalid outer niche tag (> 2) in 0x59689e0
    let mut bad = base.clone();
    put_u32(bad.get_mut(&2).unwrap(), 0, 3);
    assert_slot2_missing(&bad, "history tag 3");

    // 2. Invalid Option<Enum5> discriminant (> 5) at +0x10d in 0x5206e20
    let mut bad = base.clone();
    bad.get_mut(&2).unwrap()[272 + 0x10d] = 6;
    assert_slot2_missing(&bad, "opt enum5 = 6");

    // 3. Invalid Tif discriminant (> 10) at +0x48 in order_core
    let mut bad = base.clone();
    put_u64(bad.get_mut(&2).unwrap(), 272 + 0x20 + 0x48, 11);
    assert_slot2_missing(&bad, "tif = 11");

    // 4. Invalid Option<Cloid> tag (> 1) at +0xa1 in order_core
    let mut bad = base.clone();
    bad.get_mut(&2).unwrap()[272 + 0x20 + 0xa1] = 2;
    assert_slot2_missing(&bad, "cloid tag 2");

    // 5. Invalid side (> 1) at +0xb2 in order_core
    let mut bad = base.clone();
    bad.get_mut(&2).unwrap()[272 + 0x20 + 0xb2] = 2;
    assert_slot2_missing(&bad, "side = 2");

    // 6. Invalid outer niche tag (> 2) in 0x59d7fe0
    let mut bad = base.clone();
    put_u32(bad.get_mut(&4).unwrap(), 8, 3);
    assert_slot2_missing(&bad, "inner account tag 3");

    // 7. Invalid 0x5ab10b0 discriminant (> 1) at +0xb8 in 0x59dcd70
    let mut bad = base.clone();
    put_u32(bad.get_mut(&4).unwrap(), 224 + 8 + 0xb8, 2);
    assert_slot2_missing(&bad, "0x5ab10b0 tag 2");

    // 8. Invalid 0x43d1450 bit enum (> 1) in 0x5aad4c0
    let mut bad = base.clone();
    bad.get_mut(&4).unwrap()[16 + 0xc1] = 2;
    assert_slot2_missing(&bad, "0x43d1450 bit 2");

    // 9. Duplicate 8-byte key in 0x4da1060 inner account map
    let mut bad = base.clone();
    put_u64(bad.get_mut(&4).unwrap(), 224, 10);
    assert_slot2_missing(&bad, "duplicate inner account key");

    // 10. Multi-height BTreeSet<u64> corrupted parent backlink
    let mut bad = base.clone();
    put_u64(bad.get_mut(&6).unwrap(), 0, 999);
    assert_slot2_missing(&bad, "btree bad parent");

    // 11. Multi-height BTreeSet<u64> corrupted parent_idx
    let mut bad = base.clone();
    put_u16(bad.get_mut(&7).unwrap(), 0x60, 0);
    assert_slot2_missing(&bad, "btree bad parent_idx");

    // 12. Multi-height BTreeSet<u64> duplicate key across nodes
    let mut bad = base.clone();
    put_u64(bad.get_mut(&7).unwrap(), 8, 100);
    assert_slot2_missing(&bad, "btree duplicate key");

    // 13. Missing BuilderInfo Vec<32B> allocation
    let mut bad = base.clone();
    bad.remove(&102);
    assert_slot2_missing(&bad, "missing builder vec");
}
