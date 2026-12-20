//! Locus child 1 (`cls`, `Clearinghouse` vector) read from a compact Exchange
//! image across all 19/19 row children.
//!
//! Expected digests are pinned directly to executed node #115 (`0x43cfe60` +
//! `0x43cfeb0 -> 0x3d67690 -> 0x4504270`) in `RE-009-i11359-compact-locus-cls-full`
//! and `RE-009-node115-locus-context-root-captures/captures.tsv` row `0.1`:
//! - Top-level `cls` at Locus `+0x7c0` (`0x18` bytes, descriptor `0x64793a8`,
//!   constructor `0x43cfe60`, visitor `0x43cfeb0 -> 0x3d67690`).
//! - Each `0x510`-byte `Clearinghouse` row visits all 19 children (`0x4504270`),
//!   including `[1] user_states`, `[2] oracle`, `[9] halted_assets`, and
//!   `[17] moh` (both Arm 0 `1 << 63` and Arm 1 `< 1 << 63`).
//! - On a sealed-header compact Exchange image with populated multi-row `cls`,
//!   all 16/16 Locus children and all 59/59 Exchange slots are present and
//!   `Node115RootReport::compute_state_root()` yields a 32-byte digest.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::compute_reduction_node_root;
use std::collections::BTreeMap;

const CAPTURES: &str = include_str!(
    "../../../research/work-items/RE-009-node115-locus-context-root-captures/captures.tsv"
);
const HEIGHT: u64 = 41;
const CLS_LEN: usize = 0x18;
const ROW_LEN: usize = 0x510;
const NICHE_NONE: u64 = 1 << 63;
const MOH_OPT_NONE: u64 = NICHE_NONE + 1;

// Exchange slot 31 (`hyper_evm`) sealed-header positions for 59/59 completion.
const HYPER_EVM_OFF: usize = 0x1108;
const SEALED_LATEST_STATE: usize = HYPER_EVM_OFF + 0x1b40 + 0x300;
const SEALED_Q0_OPT_TAG: usize = HYPER_EVM_OFF + 0x1ec8;
const SEALED_Q1_OPT_TAG: usize = HYPER_EVM_OFF + 0x2278;

/// Pinned #115 BLAKE3 reduction root for empty `cls` (`len = 0`).
const EMPTY_CLS_BLAKE3: [u8; 32] = [
    0x2e, 0xe2, 0x90, 0x4b, 0xf0, 0x29, 0xcb, 0xb4,
    0x96, 0x8d, 0xde, 0x84, 0x8c, 0xb0, 0xd0, 0x31,
    0x89, 0xa1, 0xec, 0xee, 0x84, 0xff, 0x66, 0x4a,
    0x6f, 0x08, 0xb0, 0x58, 0x1b, 0xf2, 0x7f, 0x5c,
];

/// Pinned #115 BLAKE3 reduction root for the populated 3-row `cls` fixture
/// (all 19/19 row children, 261 leaves, identical across ring, tree, and gap).
const POPULATED_CLS_BLAKE3: [u8; 32] = [
    0x2e, 0xc2, 0x83, 0xdf, 0xf3, 0x26, 0xa2, 0x45,
    0x99, 0x66, 0xa8, 0x92, 0xfe, 0x27, 0xb0, 0xb7,
    0xe3, 0x20, 0xfc, 0x73, 0x9c, 0x55, 0x79, 0xb8,
    0x6c, 0x1b, 0x4b, 0x1e, 0x66, 0xdf, 0xa4, 0x69,
];

fn cls_offset() -> usize {
    let row = CAPTURES
        .lines()
        .find(|line| line.starts_with("0.1\t"))
        .unwrap();
    let cols: Vec<_> = row.split('\t').collect();
    assert_eq!(cols[1], "cls");
    assert_eq!(cols[3], "0x64793a8");
    assert_eq!(cols[4], "0x43cfeb0");
    assert_eq!(cols[5], "0x43cfe60");
    usize::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap()
}

fn sealed_empty_image() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x42c8];
    bytes[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    bytes[SEALED_LATEST_STATE..SEALED_LATEST_STATE + 8].copy_from_slice(&2u64.to_le_bytes());
    bytes[SEALED_Q0_OPT_TAG..SEALED_Q0_OPT_TAG + 4].copy_from_slice(&2u32.to_le_bytes());
    bytes[SEALED_Q1_OPT_TAG..SEALED_Q1_OPT_TAG + 4].copy_from_slice(&2u32.to_le_bytes());
    bytes
}

fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn addr(i: u8) -> [u8; 20] {
    std::array::from_fn(|j| i.wrapping_mul(17).wrapping_add(j as u8))
}

fn mk_clock(d: u32, s: u32, f: u32, gap_nibble: u8) -> [u8; 12] {
    let mut out = [0u8; 12];
    put_u32(&mut out, 0, d | u32::from(gap_nibble & 0xf));
    put_u32(&mut out, 4, s);
    put_u32(&mut out, 8, f);
    out
}

fn mk_key16(arm: u8, sub: u8, qword: u64, gap: u8) -> [u8; 16] {
    let mut b = [gap; 16];
    b[0] = arm;
    b[1] = sub;
    if arm == 1 {
        put_u64(&mut b, 8, qword);
    }
    b
}

fn mk_15b4950(f64_bits: u64, t1: Option<[u8; 12]>, t2: Option<[u8; 12]>, gap: u8) -> [u8; 0x20] {
    let mut b = [gap; 0x20];
    put_u64(&mut b, 0, f64_bits);
    if let Some(c) = t1 {
        b[0x8..0x14].copy_from_slice(&c);
    } else {
        b[0x8..0xc].fill(0);
    }
    if let Some(c) = t2 {
        b[0x14..0x20].copy_from_slice(&c);
    } else {
        b[0x14..0x18].fill(0);
    }
    b
}

fn mk_px30(f0: u64, f1: u64, f2: u64, q: u64, opt_t: Option<[u8; 12]>, gap: u8) -> [u8; 0x30] {
    let mut b = [gap; 0x30];
    put_u64(&mut b, 0x0, f0);
    put_u64(&mut b, 0x8, f1);
    put_u64(&mut b, 0x10, f2);
    put_u64(&mut b, 0x18, q);
    if let Some(c) = opt_t {
        b[0x20..0x2c].copy_from_slice(&c);
    } else {
        b[0x20..0x24].fill(0);
    }
    b
}

#[derive(Clone, Copy)]
struct Layout {
    stride: usize,
    key_len: usize,
    val_off: usize,
    parent_off: usize,
    keys_off: usize,
    vals_off: usize,
    val_size: usize,
    len_off: usize,
    edges_off: usize,
}

const M_MARGIN_TABLES: Layout = Layout { stride: 0x48, key_len: 4, val_off: 0x8, parent_off: 0x2c0, keys_off: 0x2c8, vals_off: 0x0, val_size: 0x40, len_off: 0x2f6, edges_off: 0x2f8 };
const M_TIERS: Layout = Layout { stride: 0x28, key_len: 8, val_off: 0x8, parent_off: 0x160, keys_off: 0x168, vals_off: 0x0, val_size: 0x20, len_off: 0x1c2, edges_off: 0x1c8 };
const M_DATE_PAIR: Layout = Layout { stride: 0x18, key_len: 4, val_off: 0x8, parent_off: 0xb0, keys_off: 0xb8, vals_off: 0x0, val_size: 0x10, len_off: 0xe6, edges_off: 0xe8 };
const M_U64_QWORD: Layout = Layout { stride: 0x10, key_len: 8, val_off: 0x8, parent_off: 0x0, keys_off: 0x8, vals_off: 0x60, val_size: 0x8, len_off: 0xba, edges_off: 0xc0 };
const M_U64_POS: Layout = Layout { stride: 0x48, key_len: 8, val_off: 0x8, parent_off: 0x2c0, keys_off: 0x2c8, vals_off: 0x0, val_size: 0x40, len_off: 0x322, edges_off: 0x328 };
const M_ADDR_OPT_BOOLS: Layout = Layout { stride: 0x16, key_len: 20, val_off: 0x14, parent_off: 0x0, keys_off: 0x8, vals_off: 0xe8, val_size: 0x2, len_off: 0xe6, edges_off: 0x100 };
const M_U64_PX: Layout = Layout { stride: 0x38, key_len: 8, val_off: 0x8, parent_off: 0x210, keys_off: 0x218, vals_off: 0x0, val_size: 0x30, len_off: 0x272, edges_off: 0x278 };
const M_KEY16_VAL38: Layout = Layout { stride: 0x48, key_len: 16, val_off: 0x10, parent_off: 0xb0, keys_off: 0x0, vals_off: 0xb8, val_size: 0x38, len_off: 0x322, edges_off: 0x328 };
const M_KEY16_VAL28: Layout = Layout { stride: 0x38, key_len: 16, val_off: 0x10, parent_off: 0xb0, keys_off: 0x0, vals_off: 0xb8, val_size: 0x28, len_off: 0x272, edges_off: 0x278 };
const M_KEY16_VAL20: Layout = Layout { stride: 0x30, key_len: 16, val_off: 0x10, parent_off: 0x210, keys_off: 0x160, vals_off: 0x0, val_size: 0x20, len_off: 0x21a, edges_off: 0x220 };
const M_ADDR_CLOCK: Layout = Layout { stride: 0x20, key_len: 20, val_off: 0x14, parent_off: 0x0, keys_off: 0x8, vals_off: 0xe4, val_size: 0xc, len_off: 0x16a, edges_off: 0x170 };
const M_ADDR_VAL18: Layout = Layout { stride: 0x30, key_len: 20, val_off: 0x18, parent_off: 0x0, keys_off: 0x110, vals_off: 0x8, val_size: 0x18, len_off: 0x1ee, edges_off: 0x1f0 };
const M_ENUM16_SET: Layout = Layout { stride: 0x20, key_len: 1, val_off: 0x8, parent_off: 0x0, keys_off: 0x114, vals_off: 0x8, val_size: 0x18, len_off: 0x112, edges_off: 0x120 };

struct Builder {
    next_id: u64,
    allocs: BTreeMap<u64, Vec<u8>>,
    tree_maps: bool,
    gap: u8,
}

impl Builder {
    fn new(tree_maps: bool, gap: u8) -> Self {
        Self {
            next_id: 0x1000,
            allocs: BTreeMap::new(),
            tree_maps,
            gap,
        }
    }

    fn alloc(&mut self, data: Vec<u8>) -> u64 {
        let id = self.next_id;
        self.next_id += 0x100;
        self.allocs.insert(id, data);
        id
    }

    fn mk_string(&mut self, s: &str) -> [u8; 0x18] {
        let mut out = [0u8; 0x18];
        if s.is_empty() {
            put_u64(&mut out, 8, 1);
        } else {
            let id = self.alloc(s.as_bytes().to_vec());
            put_u64(&mut out, 0, s.len() as u64 + 4);
            put_u64(&mut out, 8, id);
            put_u64(&mut out, 0x10, s.len() as u64);
        }
        out
    }

    fn mk_vec(&mut self, elems: &[Vec<u8>]) -> [u8; 0x18] {
        let mut out = [0u8; 0x18];
        if elems.is_empty() {
            put_u64(&mut out, 8, 1);
        } else {
            let raw: Vec<u8> = elems.iter().flat_map(|e| e.iter().copied()).collect();
            let id = self.alloc(raw);
            put_u64(&mut out, 0, elems.len() as u64 + 2);
            put_u64(&mut out, 8, id);
            put_u64(&mut out, 0x10, elems.len() as u64);
        }
        out
    }

    fn mk_table(&mut self, rows: &[Vec<u8>]) -> [u8; 0x48] {
        let mut out = [0u8; 0x48];
        if !rows.is_empty() {
            let raw: Vec<u8> = rows.iter().flat_map(|e| e.iter().copied()).collect();
            let id = self.alloc(raw);
            put_u64(&mut out, 0, rows.len() as u64 + 1);
            put_u64(&mut out, 8, id);
            put_u64(&mut out, 0x10, rows.len() as u64);
            put_u64(&mut out, 0x30, rows.len() as u64);
        }
        out
    }

    fn mk_u64_set(&mut self, keys: &[u64], multi: bool) -> [u8; 0x18] {
        let mut out = [0u8; 0x18];
        if keys.is_empty() {
            return out;
        }
        if multi && keys.len() == 3 {
            let mut left = vec![0u8; 0x68];
            put_u64(&mut left, 0x8, keys[0]);
            put_u16(&mut left, 0x60, 0);
            put_u16(&mut left, 0x62, 1);
            let mut right = vec![0u8; 0x68];
            put_u64(&mut right, 0x8, keys[2]);
            put_u16(&mut right, 0x60, 1);
            put_u16(&mut right, 0x62, 1);
            let lid = self.alloc(left);
            let rid = self.alloc(right);
            let mut root = vec![0u8; 0x68 + 16];
            put_u64(&mut root, 0x8, keys[1]);
            put_u16(&mut root, 0x60, 0);
            put_u16(&mut root, 0x62, 1);
            put_u64(&mut root, 0x68, lid);
            put_u64(&mut root, 0x70, rid);
            let root_id = self.alloc(root);
            put_u64(self.allocs.get_mut(&lid).unwrap(), 0, root_id);
            put_u64(self.allocs.get_mut(&rid).unwrap(), 0, root_id);
            put_u64(&mut out, 0, root_id);
            put_u64(&mut out, 8, 1);
            put_u64(&mut out, 0x10, 3);
            return out;
        }
        let mut node = vec![0u8; 0x68];
        for (i, k) in keys.iter().enumerate() {
            put_u64(&mut node, 0x8 + 8 * i, *k);
        }
        put_u16(&mut node, 0x60, 0);
        put_u16(&mut node, 0x62, keys.len() as u16);
        let id = self.alloc(node);
        put_u64(&mut out, 0, id);
        put_u64(&mut out, 8, 0);
        put_u64(&mut out, 0x10, keys.len() as u64);
        out
    }

    fn mk_addr_set(&mut self, addrs: &[[u8; 20]], multi: bool) -> [u8; 0x18] {
        let mut out = [0u8; 0x18];
        if addrs.is_empty() {
            return out;
        }
        if multi && addrs.len() == 3 {
            let mut left = vec![0u8; 0xe8];
            left[0x8..0x8 + 20].copy_from_slice(&addrs[0]);
            put_u16(&mut left, 0xe4, 0);
            put_u16(&mut left, 0xe6, 1);
            let mut right = vec![0u8; 0xe8];
            right[0x8..0x8 + 20].copy_from_slice(&addrs[2]);
            put_u16(&mut right, 0xe4, 1);
            put_u16(&mut right, 0xe6, 1);
            let lid = self.alloc(left);
            let rid = self.alloc(right);
            let mut root = vec![0u8; 0xe8 + 16];
            root[0x8..0x8 + 20].copy_from_slice(&addrs[1]);
            put_u16(&mut root, 0xe4, 0);
            put_u16(&mut root, 0xe6, 1);
            put_u64(&mut root, 0xe8, lid);
            put_u64(&mut root, 0xf0, rid);
            let root_id = self.alloc(root);
            put_u64(self.allocs.get_mut(&lid).unwrap(), 0, root_id);
            put_u64(self.allocs.get_mut(&rid).unwrap(), 0, root_id);
            put_u64(&mut out, 0, root_id);
            put_u64(&mut out, 8, 1);
            put_u64(&mut out, 0x10, 3);
            return out;
        }
        let mut node = vec![0u8; 0xe8];
        for (i, a) in addrs.iter().enumerate() {
            node[0x8 + 20 * i..0x8 + 20 * (i + 1)].copy_from_slice(a);
        }
        put_u16(&mut node, 0xe4, 0);
        put_u16(&mut node, 0xe6, addrs.len() as u16);
        let id = self.alloc(node);
        put_u64(&mut out, 0, id);
        put_u64(&mut out, 8, 0);
        put_u64(&mut out, 0x10, addrs.len() as u64);
        out
    }

    fn mk_map(&mut self, l: Layout, entries: &[(&[u8], &[u8])], wrap: bool) -> [u8; 0x20] {
        let mut out = [0u8; 0x20];
        let n = entries.len();
        if n == 0 {
            return out;
        }
        if !self.tree_maps {
            let cap = if wrap { n + 1 } else { n };
            let head = if wrap { cap - 1 } else { 0 };
            let mut buf = vec![self.gap; cap * l.stride];
            for (idx, (k, v)) in entries.iter().enumerate() {
                let slot = (head + idx) % cap;
                let base = slot * l.stride;
                assert_eq!(k.len(), l.key_len);
                assert_eq!(v.len(), l.val_size);
                buf[base..base + l.key_len].copy_from_slice(k);
                buf[base + l.val_off..base + l.val_off + l.val_size].copy_from_slice(v);
            }
            let id = self.alloc(buf);
            put_u64(&mut out, 0, cap as u64);
            put_u64(&mut out, 8, id);
            put_u64(&mut out, 0x10, head as u64);
            put_u64(&mut out, 0x18, n as u64);
            return out;
        }
        if n == 3 {
            let make_node = |k: &[u8], v: &[u8], edges: Option<(u64, u64)>| -> Vec<u8> {
                let size = l.edges_off + if edges.is_some() { 16 } else { 0 };
                let mut nd = vec![0u8; size];
                nd[l.keys_off..l.keys_off + l.key_len].copy_from_slice(k);
                nd[l.vals_off..l.vals_off + l.val_size].copy_from_slice(v);
                put_u16(&mut nd, l.len_off - 2, 0);
                put_u16(&mut nd, l.len_off, 1);
                if let Some((e0, e1)) = edges {
                    put_u64(&mut nd, l.edges_off, e0);
                    put_u64(&mut nd, l.edges_off + 8, e1);
                }
                nd
            };
            let lid = self.alloc(make_node(entries[0].0, entries[0].1, None));
            let rid = self.alloc(make_node(entries[2].0, entries[2].1, None));
            let root_id = self.alloc(make_node(entries[1].0, entries[1].1, Some((lid, rid))));
            for (idx, id) in [(0u16, lid), (1, rid)] {
                let nd = self.allocs.get_mut(&id).unwrap();
                put_u64(nd, l.parent_off, root_id);
                put_u16(nd, l.len_off - 2, idx);
            }
            put_u64(&mut out, 0, NICHE_NONE);
            put_u64(&mut out, 8, root_id);
            put_u64(&mut out, 0x10, 1);
            put_u64(&mut out, 0x18, 3);
            return out;
        }
        let mut nd = vec![0u8; l.edges_off];
        for (i, (k, v)) in entries.iter().enumerate() {
            nd[l.keys_off + i * l.key_len..l.keys_off + (i + 1) * l.key_len].copy_from_slice(k);
            nd[l.vals_off + i * l.val_size..l.vals_off + (i + 1) * l.val_size].copy_from_slice(v);
        }
        put_u16(&mut nd, l.len_off - 2, 0);
        put_u16(&mut nd, l.len_off, n as u16);
        let id = self.alloc(nd);
        put_u64(&mut out, 0, NICHE_NONE);
        put_u64(&mut out, 8, id);
        put_u64(&mut out, 0x10, 0);
        put_u64(&mut out, 0x18, n as u64);
        out
    }
}

/// Exact 3-row populated `Clearinghouse` fixture mirrored in `verify.py`.
fn build_populated_cls(tree_maps: bool, gap: u8) -> ([u8; CLS_LEN], BTreeMap<u64, Vec<u8>>) {
    let mut b = Builder::new(tree_maps, gap);
    let date1: u32 = 0xfd0645;
    let date2: u32 = 0xfd0655;
    let clk1 = mk_clock(date1 << 4, 1234, 5678, gap);
    let clk2 = mk_clock(date2 << 4, 4321, 8765, gap);

    let mut rows = Vec::with_capacity(3);
    for row_idx in 0u64..3 {
        let mut r = vec![gap; ROW_LEN];

        // [0] PerpMeta (+0x0, 0x60 B)
        let mut meta = vec![gap; 0x60];
        if row_idx == 0 {
            let mut a0 = vec![gap; 0x20];
            a0[0..0x18].copy_from_slice(&b.mk_string("BTC"));
            put_u32(&mut a0, 0x18, 5);
            a0[0x1c] = 0;
            a0[0x1d] = 3;
            let mut a1 = vec![gap; 0x20];
            a1[0..0x18].copy_from_slice(&b.mk_string(""));
            put_u32(&mut a1, 0x18, 9);
            a1[0x1c] = 2;
            a1[0x1d] = 4;
            meta[0..0x18].copy_from_slice(&b.mk_vec(&[a0, a1]));
            meta[0x18..0x30].copy_from_slice(&b.mk_string("main"));
            let mut t0 = [gap; 0x20];
            put_u32(&mut t0, 0, 1);
            put_u64(&mut t0, 8, 0x88);
            put_u64(&mut t0, 0x10, 0x77);
            t0[0x18] = 3;
            let mut t1 = [gap; 0x20];
            put_u32(&mut t1, 0, 0);
            put_u64(&mut t1, 0x10, 0x66);
            t1[0x18] = 2;
            let mut mt = [gap; 0x40];
            mt[0..0x18].copy_from_slice(&b.mk_string("T"));
            let k50 = 50u64.to_le_bytes();
            let k90 = 90u64.to_le_bytes();
            mt[0x18..0x38].copy_from_slice(&b.mk_map(M_TIERS, &[(&k50, &t0), (&k90, &t1)], true));
            put_u64(&mut mt, 0x38, 0x99);
            let k7 = 7u32.to_le_bytes();
            meta[0x30..0x50].copy_from_slice(&b.mk_map(M_MARGIN_TABLES, &[(&k7, &mt)], false));
        } else {
            meta[0..0x18].copy_from_slice(&b.mk_vec(&[]));
            meta[0x18..0x30].copy_from_slice(&b.mk_string(&format!("d{row_idx}")));
            meta[0x30..0x50].copy_from_slice(&b.mk_map(M_MARGIN_TABLES, &[], false));
        }
        put_u64(&mut meta, 0x50, 0x100 + row_idx);
        put_u64(&mut meta, 0x58, 0x200 + row_idx);
        r[0..0x60].copy_from_slice(&meta);

        // [1] user_states (+0x60, 0xe8 B)
        let mut us = vec![gap; 0xe8];
        if row_idx == 0 {
            let mk_pos = |arm: u32, lev: u32, raw: u64, sz: u64, tag: u32, f0: u64, f1: u64, f2: u64, c: u64| {
                let mut p = [gap; 0x40];
                put_u32(&mut p, 0, arm);
                put_u32(&mut p, 4, lev);
                if arm == 1 {
                    put_u64(&mut p, 8, raw);
                }
                put_u64(&mut p, 0x10, sz);
                put_u64(&mut p, 0x18, f0);
                put_u64(&mut p, 0x20, f1);
                put_u64(&mut p, 0x28, f2);
                put_u64(&mut p, 0x30, c);
                put_u32(&mut p, 0x38, tag);
                p
            };
            let p1 = mk_pos(0, 10, 0, 100, 11, 21, 22, 23, 31);
            let p2 = mk_pos(1, 20, 999, 200, 12, 24, 25, 26, 32);
            let p3 = mk_pos(0, 30, 0, 300, 13, 27, 28, 29, 33);
            let (k1, k2, k3) = (1u64.to_le_bytes(), 2u64.to_le_bytes(), 3u64.to_le_bytes());
            let pos_map = b.mk_map(M_U64_POS, &[(&k1, &p1), (&k2, &p2), (&k3, &p3)], true);

            let mut u0 = vec![gap; 0x98];
            u0[0..0x20].copy_from_slice(&pos_map);
            put_u64(&mut u0, 0x20, 0x555);
            let dk = date1.to_le_bytes();
            let dv = [0xa1u64.to_le_bytes(), 0xa2u64.to_le_bytes()].concat();
            u0[0x28..0x48].copy_from_slice(&b.mk_map(M_DATE_PAIR, &[(&dk, &dv)], false));
            put_u64(&mut u0, 0x48, 0xb1);
            put_u64(&mut u0, 0x50, 0xb2);
            put_u64(&mut u0, 0x58, 0xb3);
            put_u64(&mut u0, 0x60, 0xb4);
            u0[0x68..0x74].copy_from_slice(&clk1);
            put_u64(&mut u0, 0x78, if gap != 0 { 0xdead_beef } else { 0x1111_1111 });
            u0[0x80..0x94].copy_from_slice(&addr(1));

            let mut u1 = vec![gap; 0x98];
            u1[0..0x20].copy_from_slice(&b.mk_map(M_U64_POS, &[], false));
            put_u64(&mut u1, 0x20, 0x666);
            u1[0x28..0x48].copy_from_slice(&b.mk_map(M_DATE_PAIR, &[], false));
            put_u64(&mut u1, 0x48, 0xc1);
            put_u64(&mut u1, 0x50, 0xc2);
            put_u64(&mut u1, 0x58, 0xc3);
            put_u64(&mut u1, 0x60, 0xc4);
            u1[0x68..0x74].copy_from_slice(&clk2);
            put_u64(&mut u1, 0x78, if gap != 0 { 0xcafe_babe } else { 0x2222_2222 });
            u1[0x80..0x94].copy_from_slice(&addr(2));
            us[0..0x48].copy_from_slice(&b.mk_table(&[u0, u1]));

            let mut ir0 = vec![gap; 0x48];
            for (i, v) in [0x10u64, 0x11, 0x12, 0x13, 0x14, 0x15].into_iter().enumerate() {
                put_u64(&mut ir0, 8 * i, v);
            }
            put_u32(&mut ir0, 0x30, 0x16);
            put_u64(&mut ir0, 0x38, if gap != 0 { 0x9999 } else { 0x1234 });
            put_u64(&mut ir0, 0x40, 701);

            let mut ir1 = vec![gap; 0x48];
            for (i, v) in [0x20u64, 0x21, 0x22, 0x23, 0x24, 0x25].into_iter().enumerate() {
                put_u64(&mut ir1, 8 * i, v);
            }
            put_u32(&mut ir1, 0x30, 0x26);
            put_u64(&mut ir1, 0x38, if gap != 0 { 0x8888 } else { 0x5678 });
            put_u64(&mut ir1, 0x40, 702);

            let mut or0 = vec![gap; 0x70];
            or0[0..0x48].copy_from_slice(&b.mk_table(&[ir0, ir1]));
            put_u64(&mut or0, 0x48, 0x777);
            put_u64(&mut or0, 0x50, if gap != 0 { 0x4444 } else { 0x3333 });
            or0[0x58..0x6c].copy_from_slice(&addr(3));
            us[0x48..0x90].copy_from_slice(&b.mk_table(&[or0]));

            let (k11, v11) = (11u64.to_le_bytes(), 111u64.to_le_bytes());
            let (k22, v22) = (22u64.to_le_bytes(), 222u64.to_le_bytes());
            let (k33, v33) = (33u64.to_le_bytes(), 333u64.to_le_bytes());
            us[0x90..0xb0].copy_from_slice(&b.mk_map(M_U64_QWORD, &[(&k11, &v11), (&k22, &v22), (&k33, &v33)], true));
            us[0xb0..0xc8].copy_from_slice(&b.mk_addr_set(&[addr(4), addr(5), addr(6)], true));
            us[0xc8..0xe0].copy_from_slice(&b.mk_addr_set(&[addr(7)], false));
            us[0xe0] = 1;
        } else {
            us[0..0x48].copy_from_slice(&b.mk_table(&[]));
            us[0x48..0x90].copy_from_slice(&b.mk_table(&[]));
            us[0x90..0xb0].copy_from_slice(&b.mk_map(M_U64_QWORD, &[], false));
            us[0xb0..0xc8].copy_from_slice(&b.mk_addr_set(&[], false));
            us[0xc8..0xe0].copy_from_slice(&b.mk_addr_set(&[], false));
            us[0xe0] = 0;
        }
        r[0x60..0x148].copy_from_slice(&us);

        // [2] oracle (+0x148, 0x1b0 B)
        let mut orc = vec![gap; 0x1b0];
        if row_idx == 0 {
            let mk_tri = |base_v: u64| {
                let mut out = Vec::with_capacity(0x60);
                for k in 0u64..3 {
                    let mut e = [gap; 0x20];
                    put_u64(&mut e, 0, base_v + k * 2);
                    put_u64(&mut e, 8, base_v + k * 2 + 1);
                    e[0x10..0x1c].copy_from_slice(if k % 2 == 0 { &clk1 } else { &clk2 });
                    out.extend_from_slice(&e);
                }
                out
            };
            orc[0..0x18].copy_from_slice(&b.mk_vec(&[mk_tri(100), mk_tri(200)]));

            let mut o2 = vec![gap; 0x98];
            let mk_val38 = |b: &mut Builder, has_opt: bool, u_val: u64, a_idx: u8| {
                let mut v = [gap; 0x38];
                let mut v18 = [gap; 0x18];
                put_u64(&mut v18, 0, 0xe00 + u64::from(a_idx));
                v18[0x8..0x14].copy_from_slice(&clk1);
                let (a1, a2, a3) = (addr(10 + a_idx), addr(20 + a_idx), addr(30 + a_idx));
                v[0..0x20].copy_from_slice(&b.mk_map(M_ADDR_VAL18, &[(&a1, &v18), (&a2, &v18), (&a3, &v18)], true));
                put_u64(&mut v, 0x20, 0xf00 + u64::from(a_idx));
                put_u64(&mut v, 0x28, 0xf10 + u64::from(a_idx));
                put_u64(&mut v, 0x30, if has_opt { u_val } else { 0 });
                v
            };
            let v38_1 = mk_val38(&mut b, true, 0x701, 1);
            let v38_2 = mk_val38(&mut b, false, 0, 2);
            let v38_3 = mk_val38(&mut b, true, 0x703, 3);
            let (ek0, ek1, ek2) = (mk_key16(0, 0, 0, gap), mk_key16(0, 1, 0, gap), mk_key16(1, 2, 0xabcd, gap));
            o2[0..0x20].copy_from_slice(&b.mk_map(M_KEY16_VAL38, &[(&ek0, &v38_1), (&ek1, &v38_2), (&ek2, &v38_3)], true));
            let (ac1, ac2, ac3) = (addr(41), addr(42), addr(43));
            o2[0x20..0x40].copy_from_slice(&b.mk_map(M_ADDR_CLOCK, &[(&ac1, &clk1), (&ac2, &clk2), (&ac3, &clk1)], true));

            let mk_val28 = |e_opt: Option<u8>, u_opt: Option<u64>, f_opt: Option<u64>, b0: Option<u8>, b1: Option<u8>| {
                let mut v = [gap; 0x28];
                put_u32(&mut v, 0, u32::from(u_opt.is_some()));
                if let Some(x) = u_opt {
                    put_u64(&mut v, 8, x);
                }
                put_u32(&mut v, 0x10, u32::from(f_opt.is_some()));
                if let Some(x) = f_opt {
                    put_u64(&mut v, 0x18, x);
                }
                v[0x20] = b0.unwrap_or(2);
                v[0x21] = b1.unwrap_or(2);
                v[0x22] = e_opt.unwrap_or(3);
                v
            };
            let (vk0, vk1, vk2) = (mk_key16(0, 1, 0, gap), mk_key16(1, 0, 0x10, gap), mk_key16(1, 1, 0x20, gap));
            let vv0 = mk_val28(Some(0), Some(0x111), Some(0x3ff0_0000_0000_0000), Some(1), Some(0));
            let vv1 = mk_val28(Some(2), None, None, None, Some(1));
            let vv2 = mk_val28(None, Some(0x222), Some(0x4000_0000_0000_0000), Some(0), None);
            o2[0x40..0x60].copy_from_slice(&b.mk_map(M_KEY16_VAL28, &[(&vk0, &vv0), (&vk1, &vv1), (&vk2, &vv2)], true));
            put_u64(&mut o2, 0x60, 0x801);
            put_u64(&mut o2, 0x68, 0x4010_0000_0000_0000);
            o2[0x70] = 1;
            o2[0x71] = 1;
            o2[0x72] = 0;

            let (wk0, wk1, wk2) = (mk_key16(0, 0, 0, gap), mk_key16(1, 1, 0x33, gap), mk_key16(1, 2, 0x44, gap));
            let wv0 = mk_15b4950(0x3ff0_0000_0000_0000, Some(clk1), None, gap);
            let wv1 = mk_15b4950(0x4000_0000_0000_0000, None, Some(clk2), gap);
            let wv2 = mk_15b4950(0x4008_0000_0000_0000, Some(clk1), Some(clk2), gap);
            o2[0x78..0x98].copy_from_slice(&b.mk_map(M_KEY16_VAL20, &[(&wk0, &wv0), (&wk1, &wv1), (&wk2, &wv2)], true));
            orc[0x18..0xb0].copy_from_slice(&o2);

            let (pk1, pk2, pk3) = (1u64.to_le_bytes(), 2u64.to_le_bytes(), 3u64.to_le_bytes());
            let pv1 = mk_px30(0x3ff0_0000_0000_0000, 0x4000_0000_0000_0000, 0x4008_0000_0000_0000, 10, Some(clk1), gap);
            let pv2 = mk_px30(0x4010_0000_0000_0000, 0x4014_0000_0000_0000, 0x4018_0000_0000_0000, 20, None, gap);
            let pv3 = mk_px30(0x401c_0000_0000_0000, 0x4020_0000_0000_0000, 0x4022_0000_0000_0000, 30, Some(clk2), gap);
            orc[0xb0..0xd0].copy_from_slice(&b.mk_map(M_U64_PX, &[(&pk1, &pv1), (&pk2, &pv2), (&pk3, &pv3)], true));
            orc[0xd0..0xf0].copy_from_slice(&mk_15b4950(0x4024_0000_0000_0000, Some(clk2), Some(clk1), gap));

            let (qk5, qk6, qk7) = (5u64.to_le_bytes(), 6u64.to_le_bytes(), 7u64.to_le_bytes());
            let qv5 = mk_px30(0x3ff0_0000_0000_0000, 0x4000_0000_0000_0000, 0x4008_0000_0000_0000, 50, Some(clk1), gap);
            let qv6 = mk_px30(0x4010_0000_0000_0000, 0x4014_0000_0000_0000, 0x4018_0000_0000_0000, 60, None, gap);
            let qv7 = mk_px30(0x401c_0000_0000_0000, 0x4020_0000_0000_0000, 0x4022_0000_0000_0000, 70, Some(clk2), gap);
            orc[0xf0..0x110].copy_from_slice(&b.mk_map(M_U64_PX, &[(&qk5, &qv5), (&qk6, &qv6), (&qk7, &qv7)], true));

            let (k7, v77) = (7u64.to_le_bytes(), 77u64.to_le_bytes());
            let (k8, v88) = (8u64.to_le_bytes(), 88u64.to_le_bytes());
            let (k9, v99) = (9u64.to_le_bytes(), 99u64.to_le_bytes());
            orc[0x110..0x130].copy_from_slice(&b.mk_map(M_U64_QWORD, &[(&k7, &v77)], false));
            orc[0x130..0x150].copy_from_slice(&b.mk_map(M_U64_QWORD, &[(&k8, &v88)], false));
            orc[0x150..0x170].copy_from_slice(&b.mk_map(M_U64_QWORD, &[(&k9, &v99)], false));
            let k8e = mk_key16(0, 1, 0, gap);
            let v8e = mk_15b4950(0x4026_0000_0000_0000, None, None, gap);
            orc[0x170..0x190].copy_from_slice(&b.mk_map(M_KEY16_VAL20, &[(&k8e, &v8e)], false));
            orc[0x190..0x1b0].copy_from_slice(&mk_15b4950(0x4028_0000_0000_0000, Some(clk1), None, gap));
        } else {
            orc[0..0x18].copy_from_slice(&b.mk_vec(&[]));
            orc[0x18..0x38].copy_from_slice(&b.mk_map(M_KEY16_VAL38, &[], false));
            orc[0x38..0x58].copy_from_slice(&b.mk_map(M_ADDR_CLOCK, &[], false));
            orc[0x58..0x78].copy_from_slice(&b.mk_map(M_KEY16_VAL28, &[], false));
            put_u64(&mut orc, 0x78, 0);
            put_u64(&mut orc, 0x80, 0);
            orc[0x88] = 0;
            orc[0x89] = 0;
            orc[0x8a] = 0;
            orc[0x90..0xb0].copy_from_slice(&b.mk_map(M_KEY16_VAL20, &[], false));
            orc[0xb0..0xd0].copy_from_slice(&b.mk_map(M_U64_PX, &[], false));
            orc[0xd0..0xf0].copy_from_slice(&mk_15b4950(0, None, None, gap));
            orc[0xf0..0x110].copy_from_slice(&b.mk_map(M_U64_PX, &[], false));
            orc[0x110..0x130].copy_from_slice(&b.mk_map(M_U64_QWORD, &[], false));
            orc[0x130..0x150].copy_from_slice(&b.mk_map(M_U64_QWORD, &[], false));
            orc[0x150..0x170].copy_from_slice(&b.mk_map(M_U64_QWORD, &[], false));
            orc[0x170..0x190].copy_from_slice(&b.mk_map(M_KEY16_VAL20, &[], false));
            orc[0x190..0x1b0].copy_from_slice(&mk_15b4950(0, None, None, gap));
        }
        r[0x148..0x2f8].copy_from_slice(&orc);

        // Existing [8, 10, 15, 16]
        let dk = date1.to_le_bytes();
        let dv = [(10 + row_idx).to_le_bytes(), (20 + row_idx).to_le_bytes()].concat();
        r[0x2f8..0x318].copy_from_slice(&b.mk_map(M_DATE_PAIR, &[(&dk, &dv)], false));
        let ok = 1u64.to_le_bytes();
        let ov = (0x3ff0_0000_0000_0000 + row_idx).to_le_bytes();
        r[0x318..0x338].copy_from_slice(&b.mk_map(M_U64_QWORD, &[(&ok, &ov)], false));
        r[0x338..0x358].copy_from_slice(&b.mk_map(M_U64_QWORD, &[], false));
        r[0x358..0x378].copy_from_slice(&b.mk_map(M_U64_QWORD, &[], false));

        // [17] moh (+0x378, 0x130 B)
        let mut moh = vec![gap; 0x130];
        if row_idx == 0 {
            put_u64(&mut moh, 0, NICHE_NONE);
            let (k101, v1001) = (101u64.to_le_bytes(), 1001u64.to_le_bytes());
            let (k102, v1002) = (102u64.to_le_bytes(), 1002u64.to_le_bytes());
            moh[0x8..0x28].copy_from_slice(&b.mk_map(M_U64_QWORD, &[(&k101, &v1001)], false));
            moh[0x28..0x48].copy_from_slice(&b.mk_map(M_U64_QWORD, &[(&k102, &v1002)], false));
            put_u64(&mut moh, 0x48, 0xaa01);
            put_u64(&mut moh, 0x50, 0xaa02);
            moh[0x58..0x70].copy_from_slice(&b.mk_u64_set(&[501, 502, 503], true));
        } else {
            let mut tr0 = vec![gap; 0x28];
            put_u64(&mut tr0, 0, if gap != 0 { 0xface } else { 0x1111 });
            put_u64(&mut tr0, 8, 0x500 + row_idx);
            tr0[0x10..0x24].copy_from_slice(&addr(60 + row_idx as u8));
            moh[0..0x48].copy_from_slice(&b.mk_table(&[tr0]));

            let mut mr0 = vec![gap; 0x30];
            put_u64(&mut mr0, 0, 0x4010_0000_0000_0000 + row_idx);
            mr0[0x8] = row_idx as u8;
            if row_idx == 1 {
                mr0[0x10..0x1c].copy_from_slice(&clk1);
            } else {
                mr0[0x10..0x14].fill(0);
            }
            put_u64(&mut mr0, 0x20, if gap != 0 { 0xbeef } else { 0x2222 });
            put_u64(&mut mr0, 0x28, 900 + row_idx);
            moh[0x48..0x90].copy_from_slice(&b.mk_table(&[mr0]));

            if row_idx == 1 {
                let (a71, a72, a73) = (addr(71), addr(72), addr(73));
                let (v71, v72, v73) = ([1u8, 0], [2, gap], [0, 1]);
                moh[0x90..0xb0].copy_from_slice(&b.mk_map(M_ADDR_OPT_BOOLS, &[(&a71, &v71), (&a72, &v72), (&a73, &v73)], true));
                let (k81, v810) = (81u64.to_le_bytes(), 810u64.to_le_bytes());
                moh[0xb0..0xd0].copy_from_slice(&b.mk_map(M_U64_QWORD, &[(&k81, &v810)], false));
            } else {
                put_u64(&mut moh, 0x90, MOH_OPT_NONE);
            }

            put_u64(&mut moh, 0xd0, 0x600 + row_idx);
            moh[0xd8..0xe4].copy_from_slice(&clk1);
            moh[0xe4..0xf0].copy_from_slice(&clk2);
            moh[0xf0] = if row_idx == 1 { 0 } else { 3 };
            moh[0xf1] = (row_idx & 1) as u8;

            for qi in 0u64..6 {
                put_u64(&mut moh, 0xf8 + 8 * qi as usize, 0x700 + row_idx * 10 + qi);
            }

            let mut bx = vec![gap; 0xb0];
            bx[0..0x18].copy_from_slice(&b.mk_string(&format!("hip{row_idx}")));
            bx[0x18..0x30].copy_from_slice(&b.mk_string(&format!("dex{row_idx}")));
            let (bk, bv) = ((301 + row_idx).to_le_bytes(), (3001 + row_idx).to_le_bytes());
            bx[0x30..0x50].copy_from_slice(&b.mk_map(M_U64_QWORD, &[(&bk, &bv)], false));
            let (e0, e1, e2) = if row_idx == 1 { ([0u8], [8u8], [22u8]) } else { ([7u8], [15u8], [3u8]) };
            let s0 = b.mk_addr_set(&[addr(80 + row_idx as u8)], false);
            let s1 = b.mk_addr_set(&[addr(82 + row_idx as u8)], false);
            let s2 = b.mk_addr_set(&[addr(84 + row_idx as u8)], false);
            bx[0x50..0x70].copy_from_slice(&b.mk_map(M_ENUM16_SET, &[(&e0, &s0), (&e1, &s1), (&e2, &s2)], true));
            bx[0x70..0x84].copy_from_slice(&addr(90 + row_idx as u8));
            if row_idx == 1 {
                bx[0x84] = 1;
                bx[0x85..0x99].copy_from_slice(&addr(95));
                bx[0x99] = 0;
            } else {
                bx[0x84] = 0;
                bx[0x99] = 1;
                bx[0x9a..0xae].copy_from_slice(&addr(96));
            }
            let bx_id = b.alloc(bx);
            put_u64(&mut moh, 0x128, bx_id);
        }
        r[0x378..0x4a8].copy_from_slice(&moh);

        for (off, val) in [(0x4a8, 0x300), (0x4b0, 0x400), (0x4b8, 0x600), (0x4c0, 0x700), (0x4e0, 0xe00), (0x4e8, 0x1200)] {
            put_u64(&mut r, off, val + row_idx);
        }
        if row_idx == 0 {
            r[0x4c8..0x4e0].copy_from_slice(&b.mk_u64_set(&[10, 20, 30], true));
        } else {
            r[0x4c8..0x4e0].copy_from_slice(&b.mk_u64_set(&[], false));
        }
        r[0x4f0..0x4fc].copy_from_slice(&clk1);
        r[0x4fc..0x508].copy_from_slice(&clk2);
        r[0x508] = (row_idx & 1) as u8;
        r[0x509] = 7 + row_idx as u8;

        rows.push(r);
    }

    let cls_field = b.mk_vec(&rows);
    (cls_field, b.allocs)
}

fn borrowed(a: &BTreeMap<u64, Vec<u8>>) -> BTreeMap<u64, &[u8]> {
    a.iter().map(|(k, v)| (*k, v.as_slice())).collect()
}

fn inspect_cls(cls_field: &[u8; CLS_LEN], allocs: &BTreeMap<u64, Vec<u8>>) -> Node115RootReport {
    let mut image = sealed_empty_image();
    let off = cls_offset();
    image[off..off + CLS_LEN].copy_from_slice(cls_field);
    let refs = borrowed(allocs);
    Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &refs).unwrap()
}

fn assert_only_cls_missing(report: &Node115RootReport) {
    let missing_locus: Vec<_> = report.missing_locus_children().map(|c| (c.index, c.field)).collect();
    assert_eq!(missing_locus, vec![(1, "cls")]);
    let missing_slots: Vec<_> = report.missing_slots().map(|s| (s.index, s.field)).collect();
    assert_eq!(missing_slots, vec![(0, "locus")]);
    assert!(report.compute_state_root().is_err());
}

#[test]
fn captures_row_and_empty_cls_match_node115_blake3_root() {
    let report = inspect_cls(&[0u8; CLS_LEN], &BTreeMap::new());
    assert_eq!(report.missing_locus_children().count(), 0);
    assert_eq!(report.missing_slots().count(), 0);
    let cls = report.locus_children().nth(1).unwrap().capture.unwrap();
    assert_eq!(compute_reduction_node_root(cls).unwrap(), EMPTY_CLS_BLAKE3);
    assert!(report.compute_state_root().is_ok());
}

#[test]
fn populated_three_row_ring_and_tree_match_node115_blake3_root() {
    let (empty_report, (ring_field, ring_allocs), (tree_field, tree_allocs)) = (
        inspect_cls(&[0u8; CLS_LEN], &BTreeMap::new()),
        build_populated_cls(false, 0),
        build_populated_cls(true, 0),
    );
    let ring_report = inspect_cls(&ring_field, &ring_allocs);
    assert_eq!(ring_report.missing_locus_children().count(), 0);
    assert_eq!(ring_report.missing_slots().count(), 0);
    let ring_cls = ring_report.locus_children().nth(1).unwrap().capture.unwrap();
    assert_eq!(compute_reduction_node_root(ring_cls).unwrap(), POPULATED_CLS_BLAKE3);

    let ring_root = ring_report.compute_state_root().unwrap();
    assert_ne!(ring_root, empty_report.compute_state_root().unwrap());

    let tree_report = inspect_cls(&tree_field, &tree_allocs);
    assert_eq!(tree_report.missing_locus_children().count(), 0);
    assert_eq!(tree_report.missing_slots().count(), 0);
    let tree_cls = tree_report.locus_children().nth(1).unwrap().capture.unwrap();
    assert_eq!(tree_cls, ring_cls);
    assert_eq!(tree_report.compute_state_root().unwrap(), ring_root);
}

#[test]
fn unread_gap_invariance_preserves_cls_and_state_root() {
    let (base_field, base_allocs) = build_populated_cls(false, 0x00);
    let (gap_field, gap_allocs) = build_populated_cls(false, 0xa5);
    let base = inspect_cls(&base_field, &base_allocs);
    let gap = inspect_cls(&gap_field, &gap_allocs);
    assert_eq!(
        base.locus_children().nth(1).unwrap().capture,
        gap.locus_children().nth(1).unwrap().capture,
    );
    assert_eq!(base.compute_state_root().unwrap(), gap.compute_state_root().unwrap());
}

#[test]
fn local_admission_rejects_corrupt_nested_fields_and_isolates_only_cls() {
    let (field, allocs) = build_populated_cls(false, 0);
    let rows_id = u64::from_le_bytes(field[8..16].try_into().unwrap());
    let rows_base = allocs[&rows_id].clone();

    type AllocsMap = BTreeMap<u64, Vec<u8>>;
    let check_mut = |mutate: &dyn Fn(&mut AllocsMap)| {
        let mut bad = allocs.clone();
        mutate(&mut bad);
        assert_only_cls_missing(&inspect_cls(&field, &bad));
    };

    // [1] user_states: invalid bool (+0xe0), duplicate user table key, invalid Leverage tag, missing inner table, cyclic Address set.
    check_mut(&|a| a.get_mut(&rows_id).unwrap()[0x60 + 0xe0] = 2);
    check_mut(&|a| {
        let tbl_id = u64::from_le_bytes(rows_base[0x60 + 8..0x60 + 16].try_into().unwrap());
        let tbl = a.get_mut(&tbl_id).unwrap();
        let first_key = tbl[0x80..0x94].to_vec();
        tbl[0x98 + 0x80..0x98 + 0x94].copy_from_slice(&first_key);
    });
    check_mut(&|a| {
        let tbl_id = u64::from_le_bytes(rows_base[0x60 + 8..0x60 + 16].try_into().unwrap());
        let pos_map_id = u64::from_le_bytes(a[&tbl_id][8..16].try_into().unwrap());
        let pos_buf = a.get_mut(&pos_map_id).unwrap();
        // Wrapped ring head = 3 (cap 4), slot 3 holds entry 0, Leverage tag at +8.
        put_u32(pos_buf, 3 * 0x48 + 8, 2);
    });
    check_mut(&|a| {
        let meta_tbl_id = u64::from_le_bytes(rows_base[0x60 + 0x48 + 8..0x60 + 0x48 + 16].try_into().unwrap());
        let inner_tbl_id = u64::from_le_bytes(a[&meta_tbl_id][8..16].try_into().unwrap());
        a.remove(&inner_tbl_id);
    });
    check_mut(&|a| {
        let set_root_id = u64::from_le_bytes(rows_base[0x60 + 0xb0..0x60 + 0xb8].try_into().unwrap());
        put_u64(a.get_mut(&set_root_id).unwrap(), 0xe8, set_root_id); // self-cycle
    });

    // [2] oracle: invalid 0x364ca70 arm/sub tags, logical duplicate key with distinct padding, invalid 0x41f94a0 & 0x41f9b80 tags.
    check_mut(&|a| {
        let m_id = u64::from_le_bytes(rows_base[0x148 + 0x18 + 8..0x148 + 0x18 + 16].try_into().unwrap());
        a.get_mut(&m_id).unwrap()[3 * 0x48] = 2; // invalid arm
    });
    check_mut(&|a| {
        let m_id = u64::from_le_bytes(rows_base[0x148 + 0x18 + 8..0x148 + 0x18 + 16].try_into().unwrap());
        a.get_mut(&m_id).unwrap()[3 * 0x48 + 1] = 2; // invalid 0x41f9590 tag for Arm 0
    });
    check_mut(&|a| {
        let m_id = u64::from_le_bytes(rows_base[0x148 + 0x18 + 8..0x148 + 0x18 + 16].try_into().unwrap());
        // Entry 2 at slot (3 + 2) % 4 = 1 has Arm 1 -> invalid 0x3d3a040 tag 3.
        a.get_mut(&m_id).unwrap()[0x48 + 1] = 3;
    });
    check_mut(&|a| {
        // Logical duplicate 0x364ca70 Arm 0 key (0, 0) with different unread padding byte [2] = 0xff!
        // Slot 3 holds (0, 0, pad=0); slot 0 holds (0, 1, pad=0) -> change slot 0 to (0, 0, pad=0xff).
        let m_id = u64::from_le_bytes(rows_base[0x148 + 0x18 + 8..0x148 + 0x18 + 16].try_into().unwrap());
        let buf = a.get_mut(&m_id).unwrap();
        buf[0] = 0;
        buf[1] = 0;
        buf[2] = 0xff;
    });
    check_mut(&|a| a.get_mut(&rows_id).unwrap()[0x148 + 0x18 + 0x70] = 3); // 0x41f92f0 > 2
    check_mut(&|a| a.get_mut(&rows_id).unwrap()[0x148 + 0x18 + 0x71] = 2); // bool > 1
    check_mut(&|a| {
        let m_id = u64::from_le_bytes(rows_base[0x148 + 0x18 + 0x40 + 8..0x148 + 0x18 + 0x40 + 16].try_into().unwrap());
        a.get_mut(&m_id).unwrap()[3 * 0x38 + 0x10 + 0x22] = 4; // 0x45143f0 > 3
    });
    check_mut(&|a| {
        let m_id = u64::from_le_bytes(rows_base[0x148 + 0x18 + 0x40 + 8..0x148 + 0x18 + 0x40 + 16].try_into().unwrap());
        put_u32(a.get_mut(&m_id).unwrap(), 3 * 0x38 + 0x10, 2); // 0x45146f0 tag > 1
    });
    check_mut(&|a| {
        let m_id = u64::from_le_bytes(rows_base[0x148 + 0x18 + 0x40 + 8..0x148 + 0x18 + 0x40 + 16].try_into().unwrap());
        put_u32(a.get_mut(&m_id).unwrap(), 3 * 0x38 + 0x10 + 0x10, 2); // 0x4514cf0 tag > 1
    });
    check_mut(&|a| {
        let m_id = u64::from_le_bytes(rows_base[0x148 + 0x18 + 0x40 + 8..0x148 + 0x18 + 0x40 + 16].try_into().unwrap());
        a.get_mut(&m_id).unwrap()[3 * 0x38 + 0x10 + 0x20] = 3; // 0x45142f0 > 2
    });

    // [9] halted_assets: self-cyclic BTreeSet<u64> root node.
    check_mut(&|a| {
        let set_root_id = u64::from_le_bytes(rows_base[0x4c8..0x4d0].try_into().unwrap());
        put_u64(a.get_mut(&set_root_id).unwrap(), 0x68, set_root_id);
    });

    // [17] moh: invalid niche > 1<<63, Arm 1 null/truncated Box, invalid 0x44f3140 (23),
    // invalid 0x44e8940 (4), invalid bool, invalid 0x4512df0 niche, invalid 0x4513af0, invalid 0x3d1dc20.
    check_mut(&|a| put_u64(a.get_mut(&rows_id).unwrap(), 0x378, NICHE_NONE + 1));
    check_mut(&|a| put_u64(a.get_mut(&rows_id).unwrap(), ROW_LEN + 0x378 + 0x128, 0));
    check_mut(&|a| {
        let bx_id = u64::from_le_bytes(rows_base[ROW_LEN + 0x378 + 0x128..ROW_LEN + 0x378 + 0x130].try_into().unwrap());
        a.get_mut(&bx_id).unwrap().truncate(0xaf);
    });
    check_mut(&|a| {
        let bx_id = u64::from_le_bytes(rows_base[ROW_LEN + 0x378 + 0x128..ROW_LEN + 0x378 + 0x130].try_into().unwrap());
        a.get_mut(&bx_id).unwrap()[0x84] = 2; // Option<Address> tag > 1
    });
    check_mut(&|a| {
        let bx_id = u64::from_le_bytes(rows_base[ROW_LEN + 0x378 + 0x128..ROW_LEN + 0x378 + 0x130].try_into().unwrap());
        let map_id = u64::from_le_bytes(a[&bx_id][0x50 + 8..0x50 + 16].try_into().unwrap());
        a.get_mut(&map_id).unwrap()[3 * 0x20] = 23; // 0x44f3140 key >= 23
    });
    check_mut(&|a| a.get_mut(&rows_id).unwrap()[ROW_LEN + 0x378 + 0xf0] = 4); // 0x44e8940 > 3
    check_mut(&|a| a.get_mut(&rows_id).unwrap()[ROW_LEN + 0x378 + 0xf1] = 2); // bool > 1
    check_mut(&|a| put_u64(a.get_mut(&rows_id).unwrap(), 2 * ROW_LEN + 0x378 + 0x90, MOH_OPT_NONE + 1));
    check_mut(&|a| {
        let m_id = u64::from_le_bytes(rows_base[ROW_LEN + 0x378 + 0x90 + 8..ROW_LEN + 0x378 + 0x90 + 16].try_into().unwrap());
        a.get_mut(&m_id).unwrap()[3 * 0x16 + 0x14] = 3; // 0x4513af0 > 2
    });
    check_mut(&|a| {
        let m_id = u64::from_le_bytes(rows_base[ROW_LEN + 0x378 + 0x90 + 8..ROW_LEN + 0x378 + 0x90 + 16].try_into().unwrap());
        a.get_mut(&m_id).unwrap()[3 * 0x16 + 0x15] = 2; // second bool in Some((bool, bool)) > 1
    });
    check_mut(&|a| {
        let tbl_id = u64::from_le_bytes(rows_base[ROW_LEN + 0x378 + 0x48 + 8..ROW_LEN + 0x378 + 0x48 + 16].try_into().unwrap());
        a.get_mut(&tbl_id).unwrap()[0x8] = 3; // 0x3d1dc20 > 2
    });
}
