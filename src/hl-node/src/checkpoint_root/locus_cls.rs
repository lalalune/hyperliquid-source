//! Locus child 1 `cls` at Locus +0x7c0: descriptor 0x64793a8 (24 bytes),
//! visitor 0x43cfeb0 = `jmp 0x3d67690`, packets
//! RE-009-i11359-compact-locus-cls and RE-009-i11359-compact-locus-cls-full.
//! The vector visitor hands every 0x510-byte Clearinghouse row to child 0
//! (descriptor 0x647a010, field loop 0x4504270 over 19 children) and the stored
//! length to child 1. All rows write into the same 19 destinations, so each
//! leaf is one stream in row order.
//!
//! All 19 row fields have established readers: 15 direct fields below plus
//! `user_states` ([1], +0x60, 0x44fd0f0), `oracle` ([2], +0x148, 0x3918770),
//! `halted_assets` ([9], +0x4c8, 0x450f8a0) and `moh` ([17], +0x378, 0x44e7700)
//! in `locus_cls_fields`. An empty vector creates no row child and yields only
//! the count leaf.
use super::locus_cls_fields::{
    HALTED_ASSETS, HALTED_ASSETS_LEN, MOH, MOH_LEN, ORACLE, ORACLE_LEN, USER_STATES,
    USER_STATES_LEN, halted_assets, moh, oracle, user_states,
};
use super::locus_ftr::{Allocs, Map, Sink, at, branch, map, word};
use node115_abci::abci_hash::ReductionNode;

/// Offset of `cls` from the Locus base (captures.tsv row 0.1).
pub(super) const CLS: usize = 0x7c0;
/// Descriptor 0x64793a8 size: capacity, pointer, length.
pub(super) const CLS_LEN: usize = 0x18;

/// Row stride and the vector words (pointer +8, length +0x10).
const ROW: usize = 0x510;
const PTR: usize = 0x8;
const LEN: usize = 0x10;
/// PerpMeta (0x3d1c950, 0x60 bytes) at row +0; universe assets are 0x20 bytes.
const META: usize = 0x0;
const ASSET: usize = 0x20;

/// 0x3c69f80 (meta +0x30): u32 -> 64-byte margin table, iterator 0x37cd760.
const MARGIN_TABLES: Map = Map { stride: 0x48, key: 4, offset: 8, slots: (0x2c0, 0x2c8, 0, 0x40, 0x2f6, 0x2f8) };
/// 0x3c62770 (margin table +0x18): qword -> 32 bytes, iterator 0x37c9030.
const TIERS: Map = Map { stride: 0x28, key: 8, offset: 8, slots: (0x160, 0x168, 0, 0x20, 0x1c2, 0x1c8) };
/// 0x3c650b0 (row +0x2f8): date -> 16 bytes, iterator 0x37c4c80.
const VOLUMES: Map = Map { stride: 0x18, key: 4, offset: 8, slots: (0xb0, 0xb8, 0, 0x10, 0xe6, 0xe8) };
/// 0x3c60970 (row +0x318, +0x338, +0x358): qword -> binary64, iterator 0x37ca280.
const DISTANCES: Map = Map { stride: 0x10, key: 8, offset: 8, slots: (0, 8, 0x60, 8, 0xba, 0xc0) };

/// Raw row children with a reader: (child, row offset).
const UNITS: [(u64, usize); 5] = [(3, 0x4a8), (4, 0x4b0), (6, 0x4b8), (7, 0x4c0), (18, 0x4e8)];
const ADL: (u64, usize) = (5, 0x508); // byte 0x1419d40
const DAILY: (u64, usize) = (8, 0x2f8);
const OVERRIDES: [(u64, usize); 3] = [(10, 0x318), (15, 0x338), (16, 0x358)];
const LEVERAGE: (u64, usize) = (11, 0x509); // byte 0x44fe280 -> 0x141b700
const CLOCKS: [(u64, usize); 2] = [(12, 0x4f0), (13, 0x4fc)];
const SCALE: (u64, usize) = (14, 0x4e0); // binary64 0x46f3230 -> 0x1419900

/// A vector's element buffer (`len * stride` bytes). Local admission: a
/// nonempty vector needs its buffer.
fn elements<'a>(field: &[u8], stride: usize, allocations: Allocs<'a>) -> Option<&'a [u8]> {
    let len = usize::try_from(word(field, LEN)).ok()?;
    if len == 0 {
        return Some(&[]);
    }
    let id = word(field, PTR);
    if id == 0 {
        return None;
    }
    allocations.get(&id)?.get(..len.checked_mul(stride)?)
}

/// 0x44f5dc0: a 32-byte universe asset, four lanes (0x41ad9a0).
fn asset<'a>(sink: &mut Sink, path: &[u64], a: &[u8], allocations: Allocs<'a>) -> Option<()> {
    sink.put(&at(path, 0), &a[0x1d..0x1e]); // 0x1419620
    sink.string(&at(path, 1), &a[0..0x18], allocations)?; // 0x4303b90 -> 0x141a8c0
    sink.put(&at(path, 2), &a[0x18..0x1c]); // 0x43d0cb0 -> 0x141b470
    // 0x3d1dc20 writes code 0, 1 or 2 (byte 0, 1, other) as a qword into
    // child 0 of its one-child node (0x3bcc9c0). Local admission: 0..=2.
    let mode = a[0x1c];
    if mode > 2 {
        return None;
    }
    sink.put(&at(&at(path, 3), 0), &u64::from(mode).to_le_bytes());
    Some(())
}

/// 0x391b9b0: the 32-byte margin tier, three lanes (0x41adc70).
fn tier(sink: &mut Sink, path: &[u64], v: &[u8]) -> Option<()> {
    sink.put(&at(path, 0), &v[0x18..0x19]); // 0x44fe280 -> 0x141b700
    sink.unit(&at(path, 1), v, 0x10); // 0x46f5490
    // 0x45140f0: dword tag 1 is Some, qword-and-unit payload at +8.
    let tag = u32::from_le_bytes(v[0..4].try_into().unwrap());
    if tag > 1 {
        return None;
    }
    sink.tagged(&at(path, 2), tag == 1, |s, q| s.unit(q, v, 8));
    Some(())
}

/// 0x392b600: the 64-byte margin table, three lanes (0x41adc70).
fn margin_table<'a>(sink: &mut Sink, path: &[u64], t: &[u8], allocations: Allocs<'a>) -> Option<()> {
    sink.string(&at(path, 0), &t[0..0x18], allocations)?; // 0x141b610
    let tiers = at(path, 1);
    map(sink, &tiers, &t[0x18..0x38], &TIERS, allocations, |s, k, v| {
        s.unit(&at(&tiers, 0), k, 0); // 0x46f5490
        tier(s, &at(&tiers, 1), v)
    })?;
    sink.qword(&at(path, 2), t, 0x38); // 0x4302e70
    Some(())
}

/// 0x3d1c950: PerpMeta, five lanes (0x41ad070).
fn meta<'a>(sink: &mut Sink, path: &[u64], m: &[u8], allocations: Allocs<'a>) -> Option<()> {
    // 0x3d6af40: assets to child 0, the stored length to child 1.
    let universe = at(path, 0);
    for a in elements(&m[0..0x18], ASSET, allocations)?.chunks_exact(ASSET) {
        asset(sink, &at(&universe, 0), a, allocations)?;
    }
    sink.put(&at(&universe, 1), &m[LEN..LEN + 8]);
    sink.qword(&at(path, 1), m, 0x50); // pdi, 0x457d480
    let tables = at(path, 2);
    map(sink, &tables, &m[0x30..0x50], &MARGIN_TABLES, allocations, |s, k, v| {
        s.put(&at(&tables, 0), &k[..4]); // 0x43d0cb0 -> 0x141b470
        margin_table(s, &at(&tables, 1), v, allocations)
    })?;
    sink.qword(&at(path, 3), m, 0x58); // collateral token, 0x4302e70
    sink.string(&at(path, 4), &m[0x18..0x30], allocations)?; // 0x4303b90
    Some(())
}

/// All 19 Clearinghouse row children, under `[0, child]`.
fn row<'a>(sink: &mut Sink, r: &[u8], nodes: Allocs<'a>, allocations: Allocs<'a>) -> Option<()> {
    let p = |i| [0, i];
    meta(sink, &p(0), &r[META..META + 0x60], allocations)?;
    user_states(
        sink,
        &p(1),
        &r[USER_STATES..USER_STATES + USER_STATES_LEN],
        nodes,
        allocations,
    )?;
    oracle(sink, &p(2), &r[ORACLE..ORACLE + ORACLE_LEN], allocations)?;
    for (i, off) in UNITS {
        sink.unit(&p(i), r, off); // 0x47126a0, 0x46f5490
    }
    sink.put(&p(ADL.0), &r[ADL.1..ADL.1 + 1]);
    let (i, off) = DAILY;
    map(sink, &p(i), &r[off..off + 32], &VOLUMES, allocations, |s, k, v| {
        s.date(&[0, i, 0], k, 0); // 0x150d550 -> 0x141bdb0
        s.qword(&[0, i, 1, 0], v, 0); // 0x37ba370: 0x459ca80, 0x4303720
        s.qword(&[0, i, 1, 1], v, 8);
        Some(())
    })?;
    halted_assets(
        sink,
        &p(9),
        &r[HALTED_ASSETS..HALTED_ASSETS + HALTED_ASSETS_LEN],
        allocations,
    )?;
    for (i, off) in OVERRIDES {
        map(sink, &p(i), &r[off..off + 32], &DISTANCES, allocations, |s, k, v| {
            s.qword(&[0, i, 0], k, 0); // 0x3916050
            s.qword(&[0, i, 1], v, 0); // 0x1419900
            Some(())
        })?;
    }
    sink.put(&p(LEVERAGE.0), &r[LEVERAGE.1..LEVERAGE.1 + 1]);
    for (i, off) in CLOCKS {
        sink.clock(&p(i), r, off); // 0x3d5e950
    }
    sink.qword(&p(SCALE.0), r, SCALE.1);
    moh(sink, &p(17), &r[MOH..MOH + MOH_LEN], nodes, allocations)?;
    Some(())
}

/// Leaves of all 19 row children and the count, by raw path below `cls`.
/// `None` when a vector, map, table, set, box, String or tag is not consistent.
fn leaves(field: &[u8], nodes: Allocs<'_>, allocations: Allocs<'_>) -> Option<Vec<(Vec<u64>, ReductionNode)>> {
    let mut sink = Sink::default();
    for r in elements(field, ROW, allocations)?.chunks_exact(ROW) {
        row(&mut sink, r, nodes, allocations)?;
    }
    sink.put(&[1], &field[LEN..LEN + 8]); // 0x6479f20
    Some(sink.finish())
}

/// The `cls` child: complete for both empty and populated multi-row vectors.
pub(super) fn subtree(
    field: &[u8],
    nodes: &std::collections::BTreeMap<u64, &[u8]>,
    allocations: &std::collections::BTreeMap<u64, &[u8]>,
) -> Option<ReductionNode> {
    let leaves = leaves(field, nodes, allocations)?;
    Some(ReductionNode::Nested(branch(&leaves, 0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_abci::abci_hash::{ReductionRow, blake3_hash};
    use std::collections::BTreeMap;

    fn leaf(bytes: &[u8]) -> ReductionNode {
        ReductionNode::Leaf(blake3_hash(bytes))
    }

    fn put(b: &mut [u8], at: usize, w: u64) {
        b[at..at + 8].copy_from_slice(&w.to_le_bytes());
    }

    fn find<'a>(leaves: &'a [(Vec<u64>, ReductionNode)], path: &[u64]) -> Option<&'a ReductionNode> {
        leaves.iter().find(|(p, _)| p == path).map(|(_, v)| v)
    }

    /// Two rows with distinct scalar values, empty vectors/maps/tables/sets,
    /// and valid `moh` Arm 0 discriminants (`1 << 63`).
    fn two_rows() -> (Vec<u8>, BTreeMap<u64, Vec<u8>>) {
        let mut field = vec![0u8; CLS_LEN];
        put(&mut field, PTR, 0x10);
        put(&mut field, LEN, 2);
        let mut rows = vec![0u8; 2 * ROW];
        for (n, r) in rows.chunks_exact_mut(ROW).enumerate() {
            let k = n as u64 + 1;
            put(r, 0x50, 0x100 + k);
            put(r, 0x58, 0x200 + k);
            put(r, MOH, super::super::locus_scl::NICHE_NONE);
            for (i, off) in UNITS {
                put(r, off, 0x1000 * i + k);
            }
            put(r, 0x4e0, 0x3000 + k);
            r[0x508] = n as u8;
            r[0x509] = 7 + n as u8;
            r[0x4f0..0x4fc].copy_from_slice(&[k as u8; 12]);
            r[0x4fc..0x508].copy_from_slice(&[0x10 + k as u8; 12]);
        }
        (field, BTreeMap::from([(0x10, rows)]))
    }

    fn borrowed(a: &BTreeMap<u64, Vec<u8>>) -> BTreeMap<u64, &[u8]> {
        a.iter().map(|(k, v)| (*k, v.as_slice())).collect()
    }

    #[test]
    fn empty_vector_is_only_the_count() {
        let field = [0u8; CLS_LEN];
        let got = subtree(&field, &BTreeMap::new(), &BTreeMap::new()).unwrap();
        let want = ReductionNode::Nested(vec![ReductionRow { index: 1, value: leaf(&0u64.to_le_bytes()) }]);
        assert_eq!(got, want);
    }

    #[test]
    fn rows_share_columns_in_row_order() {
        let (field, allocs) = two_rows();
        let b = borrowed(&allocs);
        let leaves = leaves(&field, &b, &b).unwrap();
        let words = |a: u64, b: u64| leaf(&[a.to_le_bytes(), b.to_le_bytes()].concat());
        assert_eq!(find(&leaves, &[1]), Some(&leaf(&2u64.to_le_bytes())));
        assert_eq!(find(&leaves, &[0, 0, 1]), Some(&words(0x101, 0x102)));
        assert_eq!(find(&leaves, &[0, 0, 3]), Some(&words(0x201, 0x202)));
        // Empty Strings still write their LE64 length.
        assert_eq!(find(&leaves, &[0, 0, 4]), Some(&words(0, 0)));
        assert_eq!(find(&leaves, &[0, 0, 0, 1]), Some(&words(0, 0)));
        for (i, _) in UNITS {
            assert_eq!(find(&leaves, &[0, i, 0]), Some(&words(0x1000 * i + 1, 0x1000 * i + 2)));
            assert_eq!(find(&leaves, &[0, i, 1]), Some(&leaf(&[])));
        }
        assert_eq!(find(&leaves, &[0, 5]), Some(&leaf(&[0, 1])));
        assert_eq!(find(&leaves, &[0, 11]), Some(&leaf(&[7, 8])));
        assert_eq!(find(&leaves, &[0, 14]), Some(&words(0x3001, 0x3002)));
        for (i, _) in OVERRIDES {
            assert_eq!(find(&leaves, &[0, i, 2]), Some(&words(0, 0)));
            assert_eq!(find(&leaves, &[0, i, 0]), None);
        }
        // No universe asset and no map entry: only lengths and counts.
        assert_eq!(find(&leaves, &[0, 0, 0, 0, 0]), None);
        // All 19 row children are now read (including [1], [2], [9], [17]).
        for i in [1u64, 2, 9, 17] {
            assert!(leaves.iter().any(|(p, _)| p.starts_with(&[0, i])));
        }
        assert!(subtree(&field, &b, &b).is_some());
        // Clearing moh's Arm 0 niche produces Arm 1 with a null Box pointer -> None.
        let mut bad = allocs.clone();
        put(bad.get_mut(&0x10).unwrap(), MOH, 0);
        let bad_b = borrowed(&bad);
        assert_eq!(subtree(&field, &bad_b, &bad_b), None);
    }

    #[test]
    fn universe_assets_and_margin_mode() {
        let (field, mut allocs) = two_rows();
        // Row 0: two assets with names "AB" and "", modes 0 and 2.
        let rows = allocs.get_mut(&0x10).unwrap();
        put(rows, 8, 0x20);
        put(rows, LEN, 2);
        let mut assets = vec![0u8; 2 * ASSET];
        put(&mut assets, 8, 0x30);
        put(&mut assets, LEN, 2);
        assets[0x18..0x1c].copy_from_slice(&5u32.to_le_bytes());
        assets[0x1c] = 0;
        assets[0x1d] = 3;
        assets[ASSET + 0x18..ASSET + 0x1c].copy_from_slice(&9u32.to_le_bytes());
        assets[ASSET + 0x1c] = 2;
        assets[ASSET + 0x1d] = 4;
        allocs.insert(0x20, assets);
        allocs.insert(0x30, b"AB".to_vec());
        let b = borrowed(&allocs);
        let leaves = leaves(&field, &b, &b).unwrap();
        let u = |p: &[u64]| find(&leaves, &[&[0, 0, 0, 0][..], p].concat()).cloned();
        assert_eq!(u(&[0]), Some(leaf(&[3, 4])));
        assert_eq!(u(&[1]), Some(leaf(&[&2u64.to_le_bytes()[..], b"AB", &0u64.to_le_bytes()].concat())));
        assert_eq!(u(&[2]), Some(leaf(&[5, 0, 0, 0, 9, 0, 0, 0])));
        assert_eq!(u(&[3, 0]), Some(leaf(&[0u64.to_le_bytes(), 2u64.to_le_bytes()].concat())));
        // Universe lengths 2 (row 0) and 0 (row 1).
        let lens = [2u64.to_le_bytes(), 0u64.to_le_bytes()].concat();
        assert_eq!(find(&leaves, &[0, 0, 0, 1]), Some(&leaf(&lens)));
        // A mode byte other than 0..=2 is not a Rust value.
        let mut bad = allocs.clone();
        bad.get_mut(&0x20).unwrap()[0x1c] = 3;
        assert_eq!(leaves_of(&field, &bad), None);
        // A missing asset buffer.
        let mut bad = allocs.clone();
        bad.remove(&0x20);
        assert_eq!(leaves_of(&field, &bad), None);
    }

    /// A ring map field: capacity = length = `n`, head 0, buffer `id`.
    fn ring(b: &mut [u8], at: usize, id: u64, n: u64) {
        put(b, at, n);
        put(b, at + 8, id);
        put(b, at + 0x10, 0);
        put(b, at + 0x18, n);
    }

    #[test]
    fn maps_write_keys_values_and_counts_across_rows() {
        let (field, mut allocs) = two_rows();
        let rows = allocs.get_mut(&0x10).unwrap();
        // Row 0: one margin table (key 7) with one tier (key 50), one daily
        // volume (packed date 0xfd0645) and two distances in +0x318.
        ring(rows, 0x30, 0x40, 1);
        ring(rows, 0x2f8, 0x50, 1);
        ring(rows, 0x318, 0x60, 2);
        // Row 1: one distance in +0x358.
        ring(&mut rows[ROW..], 0x358, 0x70, 1);
        let mut table = vec![0u8; 0x48];
        table[0..4].copy_from_slice(&7u32.to_le_bytes());
        put(&mut table, 8 + 8, 0x80); // name "T"
        put(&mut table, 8 + 0x10, 1);
        ring(&mut table, 8 + 0x18, 0x90, 1);
        put(&mut table, 8 + 0x38, 0x99);
        let mut tiers = vec![0u8; 0x28];
        put(&mut tiers, 0, 50);
        tiers[8..12].copy_from_slice(&1u32.to_le_bytes()); // Some
        put(&mut tiers, 8 + 8, 0x88);
        put(&mut tiers, 8 + 0x10, 0x77);
        tiers[8 + 0x18] = 3;
        let mut volumes = vec![0u8; 0x18];
        volumes[0..4].copy_from_slice(&0xfd0645u32.to_le_bytes());
        put(&mut volumes, 8, 0x11);
        put(&mut volumes, 0x10, 0x12);
        let mut distances = vec![0u8; 0x20];
        for (i, w) in [1u64, 0x21, 2, 0x22].into_iter().enumerate() {
            put(&mut distances, 8 * i, w);
        }
        let mut last = vec![0u8; 0x10];
        put(&mut last, 0, 3);
        put(&mut last, 8, 0x23);
        allocs.extend([(0x40, table), (0x80, b"T".to_vec()), (0x90, tiers), (0x50, volumes),
                       (0x60, distances), (0x70, last)]);
        let leaves = leaves_of(&field, &allocs).unwrap();
        let get = |p: &[u64]| find(&leaves, p).cloned();
        let w = |xs: &[u64]| leaf(&xs.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>());
        // Margin tables [0,0,2]: u32 keys, table columns, per-row counts.
        assert_eq!(get(&[0, 0, 2, 0]), Some(leaf(&7u32.to_le_bytes())));
        assert_eq!(get(&[0, 0, 2, 1, 0]), Some(leaf(&[&1u64.to_le_bytes()[..], b"T"].concat())));
        assert_eq!(get(&[0, 0, 2, 1, 1, 0, 0]), Some(w(&[50])));
        assert_eq!(get(&[0, 0, 2, 1, 1, 0, 1]), Some(leaf(&[])));
        assert_eq!(get(&[0, 0, 2, 1, 1, 1, 0]), Some(leaf(&[3])));
        assert_eq!(get(&[0, 0, 2, 1, 1, 1, 1, 0]), Some(w(&[0x77])));
        assert_eq!(get(&[0, 0, 2, 1, 1, 1, 2, 0, 0]), Some(w(&[0x88])));
        assert_eq!(get(&[0, 0, 2, 1, 1, 1, 2, 1]), Some(w(&[1])));
        assert_eq!(get(&[0, 0, 2, 1, 1, 2]), Some(w(&[1])));
        assert_eq!(get(&[0, 0, 2, 1, 2]), Some(w(&[0x99])));
        assert_eq!(get(&[0, 0, 2, 2]), Some(w(&[1, 0])));
        // Daily volumes [0,8]: day number 738985 (executed 0x141bdb0).
        assert_eq!(get(&[0, 8, 0]), Some(leaf(&738985i32.to_le_bytes())));
        assert_eq!(get(&[0, 8, 1, 0]), Some(w(&[0x11])));
        assert_eq!(get(&[0, 8, 1, 1]), Some(w(&[0x12])));
        assert_eq!(get(&[0, 8, 2]), Some(w(&[1, 0])));
        // Distances: keys and values in ring order, separate per field.
        assert_eq!(get(&[0, 10, 0]), Some(w(&[1, 2])));
        assert_eq!(get(&[0, 10, 1]), Some(w(&[0x21, 0x22])));
        assert_eq!(get(&[0, 10, 2]), Some(w(&[2, 0])));
        assert_eq!(get(&[0, 15, 0]), None);
        assert_eq!(get(&[0, 16, 0]), Some(w(&[3])));
        assert_eq!(get(&[0, 16, 2]), Some(w(&[0, 1])));
        // A tier option tag other than 0 or 1, and a duplicate distance key.
        let mut bad = allocs.clone();
        bad.get_mut(&0x90).unwrap()[8] = 2;
        assert_eq!(leaves_of(&field, &bad), None);
        let mut bad = allocs.clone();
        put(bad.get_mut(&0x60).unwrap(), 0x10, 1);
        assert_eq!(leaves_of(&field, &bad), None);
        // A None tier writes only its tag.
        let mut none = allocs.clone();
        none.get_mut(&0x90).unwrap()[8] = 0;
        let leaves = leaves_of(&field, &none).unwrap();
        assert_eq!(find(&leaves, &[0, 0, 2, 1, 1, 1, 2, 0, 0]), None);
        assert_eq!(find(&leaves, &[0, 0, 2, 1, 1, 1, 2, 1]).cloned(), Some(w(&[0])));
    }

    fn leaves_of(field: &[u8], a: &BTreeMap<u64, Vec<u8>>) -> Option<Vec<(Vec<u64>, ReductionNode)>> {
        let b = borrowed(a);
        leaves(field, &b, &b)
    }

    #[test]
    fn corrupt_outer_vector() {
        let (mut field, allocs) = two_rows();
        assert!(leaves_of(&field, &allocs).is_some());
        put(&mut field, PTR, 0);
        assert_eq!(leaves_of(&field, &allocs), None);
        put(&mut field, PTR, 0x10);
        put(&mut field, LEN, 3);
        assert_eq!(leaves_of(&field, &allocs), None);
    }
}
