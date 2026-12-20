//! Locus child 2 (`scl`, `SpotClearinghouse`) read from a compact Exchange image.
//!
//! Expected trees are derived independently from the pinned #115 capture
//! table (`RE-009-node115-locus-context-root-captures/captures.tsv`) and
//! `RE-009-i11359-compact-locus-scl`:
//! - Top-level `scl` at Locus +0x80 (`0x5f0` bytes, descriptor `0x64793d0`,
//!   constructor `0x3bca2d0`, visitor `0x3bca370`, 14 children).
//! - Closing `[0.2] scl` completes all 16/16 compact Locus children and, on a
//!   sealed-header compact Exchange image, supplies all 59/59 Exchange slots
//!   so `Node115RootReport::compute_state_root()` yields a 32-byte digest.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, blake3_hash, compute_reduction_node_root,
};
use std::collections::BTreeMap;

const CAPTURES: &str = include_str!(
    "../../../research/work-items/RE-009-node115-locus-context-root-captures/captures.tsv"
);
const HEIGHT: u64 = 41;
const SCL_LEN: usize = 0x5f0;
const NICHE_NONE: u64 = 1 << 63;

// Exchange slot 31 (`hyper_evm`) sealed-header positions for 59/59 completion.
const HYPER_EVM_OFF: usize = 0x1108;
const SEALED_LATEST_STATE: usize = HYPER_EVM_OFF + 0x1b40 + 0x300;
const SEALED_Q0_OPT_TAG: usize = HYPER_EVM_OFF + 0x1ec8;
const SEALED_Q1_OPT_TAG: usize = HYPER_EVM_OFF + 0x2278;

fn scl_offset() -> usize {
    let row = CAPTURES
        .lines()
        .find(|line| line.starts_with("0.2\t"))
        .unwrap();
    let cols: Vec<_> = row.split('\t').collect();
    assert_eq!(cols[1], "scl");
    assert_eq!(cols[3], "0x64793d0");
    assert_eq!(cols[4], "0x3bca370");
    assert_eq!(cols[5], "0x3bca2d0");
    usize::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap()
}

fn compact_image() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x42c8];
    bytes[0x28..0x30].copy_from_slice(&HEIGHT.to_le_bytes());
    bytes
}

fn sealed_empty_image() -> Vec<u8> {
    let mut bytes = compact_image();
    // [1] SealedHeader OnceLock state = 2 (cached hash ready), [2.2]/[3.2] = None (tag 2).
    bytes[SEALED_LATEST_STATE..SEALED_LATEST_STATE + 8].copy_from_slice(&2u64.to_le_bytes());
    bytes[SEALED_Q0_OPT_TAG..SEALED_Q0_OPT_TAG + 4].copy_from_slice(&2u32.to_le_bytes());
    bytes[SEALED_Q1_OPT_TAG..SEALED_Q1_OPT_TAG + 4].copy_from_slice(&2u32.to_le_bytes());
    bytes
}

fn pack_date(year: i32, ordinal: i32, flags: u32) -> [u8; 4] {
    let raw = (year << 13) | ((ordinal & 0x1ff) << 4) | (flags as i32 & 0xf);
    raw.to_le_bytes()
}

fn pack_clock(year: i32, ordinal: i32, secs: u32, frac: u32, flags: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&pack_date(year, ordinal, flags));
    out[4..8].copy_from_slice(&secs.to_le_bytes());
    out[8..12].copy_from_slice(&frac.to_le_bytes());
    out
}

fn days_from_ce(raw4: [u8; 4]) -> i64 {
    let d = i32::from_le_bytes(raw4);
    let year = i64::from(d >> 13);
    let ordinal = i64::from((d >> 4) & 0x1ff);
    let mut y = year - 1;
    let mut days = 0i64;
    if year <= 0 {
        let cycles = (1 - year) / 400 + 1;
        y += cycles * 400;
        days -= cycles * 146_097;
    }
    let h = y / 100;
    days + ordinal + ((y * 1461) >> 2) - h + (h >> 2)
}

fn encoded_date(raw4: [u8; 4]) -> [u8; 4] {
    (days_from_ce(raw4) as i32).to_le_bytes()
}

fn encoded_clock(raw12: [u8; 12]) -> [u8; 12] {
    let days = days_from_ce(raw12[0..4].try_into().unwrap()) - 719_163;
    let secs = i64::from(u32::from_le_bytes(raw12[4..8].try_into().unwrap()));
    let frac = u32::from_le_bytes(raw12[8..12].try_into().unwrap());
    let mut out = [0u8; 12];
    out[0..8].copy_from_slice(&(days * 86_400 + secs).to_le_bytes());
    out[8..12].copy_from_slice(&frac.to_le_bytes());
    out
}

/// Independent test-local raw-stream tree oracle.
#[derive(Default)]
struct Oracle(BTreeMap<Vec<u64>, Vec<u8>>);

impl Oracle {
    fn put(&mut self, path: &[u64], bytes: &[u8]) {
        self.0.entry(path.to_vec()).or_default().extend_from_slice(bytes);
    }

    fn qword(&mut self, path: &[u64], v: u64) {
        self.put(path, &v.to_le_bytes());
    }

    fn byte(&mut self, path: &[u64], v: u8) {
        self.put(path, &[v]);
    }

    fn date(&mut self, path: &[u64], raw4: [u8; 4]) {
        self.put(path, &encoded_date(raw4));
    }

    fn clock(&mut self, path: &[u64], raw12: [u8; 12]) {
        self.put(path, &encoded_clock(raw12));
    }

    fn unit(&mut self, path: &[u64], v: u64) {
        let mut p0 = path.to_vec();
        p0.push(0);
        self.qword(&p0, v);
        let mut p1 = path.to_vec();
        p1.push(1);
        self.put(&p1, &[]);
    }

    fn string(&mut self, path: &[u64], s: &str) {
        self.qword(path, s.len() as u64);
        self.put(path, s.as_bytes());
    }

    fn build(&self) -> ReductionNode {
        let leaves: Vec<(Vec<u64>, ReductionNode)> = self
            .0
            .iter()
            .map(|(p, b)| (p.clone(), ReductionNode::Leaf(blake3_hash(b))))
            .collect();
        ReductionNode::Nested(group(&leaves, 0))
    }
}

fn group(leaves: &[(Vec<u64>, ReductionNode)], depth: usize) -> Vec<ReductionRow> {
    let mut rows = Vec::new();
    let mut i = 0;
    while i < leaves.len() {
        let idx = leaves[i].0[depth];
        let mut j = i;
        while j < leaves.len() && leaves[j].0[depth] == idx {
            j += 1;
        }
        let slice = &leaves[i..j];
        let value = if slice.len() == 1 && slice[0].0.len() == depth + 1 {
            slice[0].1.clone()
        } else {
            ReductionNode::Nested(group(slice, depth + 1))
        };
        rows.push(ReductionRow { index: idx, value });
        i = j;
    }
    rows
}

fn count_leaves(node: &ReductionNode) -> usize {
    match node {
        ReductionNode::Leaf(_) => 1,
        ReductionNode::Nested(rows) => rows.iter().map(|r| count_leaves(&r.value)).sum(),
    }
}

/// Map layout tuple matching `#115` ring and tree layouts.
#[derive(Clone, Copy)]
struct MapLayout {
    stride: usize,
    key: usize,
    offset: usize,
    parent: usize,
    keys: usize,
    vals: usize,
    vsize: usize,
    len_off: usize,
    edges: usize,
}

const M_DATE_PAIR: MapLayout = MapLayout { stride: 0x18, key: 4, offset: 0x8, parent: 0xb0, keys: 0xb8, vals: 0x0, vsize: 0x10, len_off: 0xe6, edges: 0xe8 };
const M_HOLDINGS: MapLayout = MapLayout { stride: 0x60, key: 8, offset: 0x8, parent: 0x0, keys: 0x8, vals: 0x60, vsize: 0x58, len_off: 0x42a, edges: 0x430 };
const M_ADDR_UNIT: MapLayout = MapLayout { stride: 0x20, key: 20, offset: 0x18, parent: 0x0, keys: 0x60, vals: 0x8, vsize: 0x8, len_off: 0x13e, edges: 0x140 };
const M_U64_UNIT: MapLayout = MapLayout { stride: 0x10, key: 8, offset: 0x8, parent: 0x0, keys: 0x8, vals: 0x60, vsize: 0x8, len_off: 0xba, edges: 0xc0 };
const M_ADDR_INNER: MapLayout = MapLayout { stride: 0x38, key: 20, offset: 0x18, parent: 0x160, keys: 0x168, vals: 0x0, vsize: 0x20, len_off: 0x246, edges: 0x248 };
const M_U64_AB: MapLayout = MapLayout { stride: 0x20, key: 8, offset: 0x8, parent: 0x0, keys: 0x8, vals: 0x64, vsize: 0x15, len_off: 0x62, edges: 0x150 };
const M_ADDR_U64SET: MapLayout = MapLayout { stride: 0x30, key: 20, offset: 0x18, parent: 0x0, keys: 0x110, vals: 0x8, vsize: 0x18, len_off: 0x1ee, edges: 0x1f0 };
const M_U64_TRIPLE: MapLayout = MapLayout { stride: 0x20, key: 8, offset: 0x8, parent: 0x0, keys: 0x8, vals: 0x60, vsize: 0x18, len_off: 0x16a, edges: 0x170 };
const M_BYTES16: MapLayout = MapLayout { stride: 0x18, key: 16, offset: 0x10, parent: 0xb0, keys: 0x0, vals: 0xb8, vsize: 0x8, len_off: 0x112, edges: 0x118 };
const M_STR_ADDR: MapLayout = MapLayout { stride: 0x30, key: 24, offset: 0x18, parent: 0x0, keys: 0x8, vals: 0x110, vsize: 0x14, len_off: 0x1ee, edges: 0x1f0 };
const M_U64_CLOCK: MapLayout = MapLayout { stride: 0x18, key: 8, offset: 0x8, parent: 0x0, keys: 0x8, vals: 0x60, vsize: 0xc, len_off: 0xe6, edges: 0xe8 };
const M_U64_ENUM2: MapLayout = MapLayout { stride: 0x10, key: 8, offset: 0x8, parent: 0x0, keys: 0x8, vals: 0x64, vsize: 0x1, len_off: 0x62, edges: 0x70 };
const M_STR_OUTCOME: MapLayout = MapLayout { stride: 0x98, key: 24, offset: 0x18, parent: 0x580, keys: 0x588, vals: 0x0, vsize: 0x80, len_off: 0x692, edges: 0x698 };
const M_STR_ENUM7: MapLayout = MapLayout { stride: 0x20, key: 24, offset: 0x18, parent: 0x0, keys: 0x8, vals: 0x114, vsize: 0x1, len_off: 0x112, edges: 0x120 };
const M_ADDR_DEPLOY: MapLayout = MapLayout { stride: 0x68, key: 20, offset: 0x18, parent: 0x370, keys: 0x378, vals: 0x0, vsize: 0x50, len_off: 0x456, edges: 0x458 };
const M_ENUM5_SET: MapLayout = MapLayout { stride: 0x20, key: 1, offset: 0x8, parent: 0x0, keys: 0x114, vals: 0x8, vsize: 0x18, len_off: 0x112, edges: 0x120 };
const M_U64_STATS: MapLayout = MapLayout { stride: 0xa8, key: 8, offset: 0x8, parent: 0x6e0, keys: 0x6e8, vals: 0x0, vsize: 0xa0, len_off: 0x742, edges: 0x748 };
const M_DATE_UNIT: MapLayout = MapLayout { stride: 0x10, key: 4, offset: 0x8, parent: 0x0, keys: 0x60, vals: 0x8, vsize: 0x8, len_off: 0x8e, edges: 0x90 };
const M_DATE_SROW: MapLayout = MapLayout { stride: 0x28, key: 4, offset: 0x8, parent: 0x160, keys: 0x168, vals: 0x0, vsize: 0x20, len_off: 0x196, edges: 0x198 };

struct FixtureBuilder {
    next_id: u64,
    allocs: BTreeMap<u64, Vec<u8>>,
    tree_maps: bool,
}

impl FixtureBuilder {
    fn new(tree_maps: bool) -> Self {
        Self {
            next_id: 0x1000,
            allocs: BTreeMap::new(),
            tree_maps,
        }
    }

    fn alloc(&mut self, data: Vec<u8>) -> u64 {
        let id = self.next_id;
        self.next_id += 0x100;
        self.allocs.insert(id, data);
        id
    }

    fn borrowed(&self) -> BTreeMap<u64, &[u8]> {
        self.allocs.iter().map(|(&k, v)| (k, v.as_slice())).collect()
    }

    fn mk_string(&mut self, s: &str) -> [u8; 24] {
        let mut out = [0u8; 24];
        let cap = (s.len() + 4) as u64;
        let ptr = if s.is_empty() { 1 } else { self.alloc(s.as_bytes().to_vec()) };
        out[0..8].copy_from_slice(&cap.to_le_bytes());
        out[8..16].copy_from_slice(&ptr.to_le_bytes());
        out[16..24].copy_from_slice(&(s.len() as u64).to_le_bytes());
        out
    }

    fn mk_vec(&mut self, elems: &[Vec<u8>]) -> [u8; 24] {
        let mut out = [0u8; 24];
        if elems.is_empty() {
            return out;
        }
        let mut raw = Vec::new();
        for e in elems {
            raw.extend_from_slice(e);
        }
        let ptr = self.alloc(raw);
        let cap = (elems.len() + 2) as u64;
        out[0..8].copy_from_slice(&cap.to_le_bytes());
        out[8..16].copy_from_slice(&ptr.to_le_bytes());
        out[16..24].copy_from_slice(&(elems.len() as u64).to_le_bytes());
        out
    }

    fn mk_table(&mut self, rows: &[Vec<u8>]) -> [u8; 0x48] {
        let mut out = [0u8; 0x48];
        if rows.is_empty() {
            return out;
        }
        let mut raw = Vec::new();
        for r in rows {
            raw.extend_from_slice(r);
        }
        let ptr = self.alloc(raw);
        let cap = (rows.len() + 1) as u64;
        let n = rows.len() as u64;
        out[0..8].copy_from_slice(&cap.to_le_bytes());
        out[8..16].copy_from_slice(&ptr.to_le_bytes());
        out[16..24].copy_from_slice(&n.to_le_bytes());
        out[0x30..0x38].copy_from_slice(&n.to_le_bytes());
        out
    }

    fn mk_addr_set(&mut self, addrs: &[[u8; 20]], multi_node: bool) -> [u8; 24] {
        let mut out = [0u8; 24];
        if addrs.is_empty() {
            return out;
        }
        let (root_id, height) = if multi_node && addrs.len() >= 3 {
            let root = self.next_id;
            self.next_id += 0x100;
            let mut left = vec![0u8; 0xe8];
            left[0..8].copy_from_slice(&root.to_le_bytes());
            left[8..28].copy_from_slice(&addrs[0]);
            left[0xe4..0xe6].copy_from_slice(&0u16.to_le_bytes());
            left[0xe6..0xe8].copy_from_slice(&1u16.to_le_bytes());
            let left_id = self.alloc(left);

            let mut right = vec![0u8; 0xe8];
            right[0..8].copy_from_slice(&root.to_le_bytes());
            for (i, a) in addrs[2..].iter().enumerate() {
                right[8 + i * 20..8 + (i + 1) * 20].copy_from_slice(a);
            }
            right[0xe4..0xe6].copy_from_slice(&1u16.to_le_bytes());
            right[0xe6..0xe8].copy_from_slice(&((addrs.len() - 2) as u16).to_le_bytes());
            let right_id = self.alloc(right);

            let mut root_node = vec![0u8; 0x148];
            root_node[8..28].copy_from_slice(&addrs[1]);
            root_node[0xe6..0xe8].copy_from_slice(&1u16.to_le_bytes());
            root_node[0xe8..0xf0].copy_from_slice(&left_id.to_le_bytes());
            root_node[0xf0..0xf8].copy_from_slice(&right_id.to_le_bytes());
            self.allocs.insert(root, root_node);
            (root, 1u64)
        } else {
            let mut leaf = vec![0u8; 0xe8];
            for (i, a) in addrs.iter().enumerate() {
                leaf[8 + i * 20..8 + (i + 1) * 20].copy_from_slice(a);
            }
            leaf[0xe6..0xe8].copy_from_slice(&(addrs.len() as u16).to_le_bytes());
            (self.alloc(leaf), 0u64)
        };
        out[0..8].copy_from_slice(&root_id.to_le_bytes());
        out[8..16].copy_from_slice(&height.to_le_bytes());
        out[16..24].copy_from_slice(&(addrs.len() as u64).to_le_bytes());
        out
    }

    fn mk_u64_set(&mut self, vals: &[u64], multi_node: bool) -> [u8; 24] {
        let mut out = [0u8; 24];
        if vals.is_empty() {
            return out;
        }
        let (root_id, height) = if multi_node && vals.len() >= 3 {
            let root = self.next_id;
            self.next_id += 0x100;
            let mut left = vec![0u8; 0x68];
            left[0..8].copy_from_slice(&root.to_le_bytes());
            left[8..16].copy_from_slice(&vals[0].to_le_bytes());
            left[0x60..0x62].copy_from_slice(&0u16.to_le_bytes());
            left[0x62..0x64].copy_from_slice(&1u16.to_le_bytes());
            let left_id = self.alloc(left);

            let mut right = vec![0u8; 0x68];
            right[0..8].copy_from_slice(&root.to_le_bytes());
            for (i, v) in vals[2..].iter().enumerate() {
                right[8 + i * 8..16 + i * 8].copy_from_slice(&v.to_le_bytes());
            }
            right[0x60..0x62].copy_from_slice(&1u16.to_le_bytes());
            right[0x62..0x64].copy_from_slice(&((vals.len() - 2) as u16).to_le_bytes());
            let right_id = self.alloc(right);

            let mut root_node = vec![0u8; 0xc8];
            root_node[8..16].copy_from_slice(&vals[1].to_le_bytes());
            root_node[0x62..0x64].copy_from_slice(&1u16.to_le_bytes());
            root_node[0x68..0x70].copy_from_slice(&left_id.to_le_bytes());
            root_node[0x70..0x78].copy_from_slice(&right_id.to_le_bytes());
            self.allocs.insert(root, root_node);
            (root, 1u64)
        } else {
            let mut leaf = vec![0u8; 0x68];
            for (i, v) in vals.iter().enumerate() {
                leaf[8 + i * 8..16 + i * 8].copy_from_slice(&v.to_le_bytes());
            }
            leaf[0x62..0x64].copy_from_slice(&(vals.len() as u16).to_le_bytes());
            (self.alloc(leaf), 0u64)
        };
        out[0..8].copy_from_slice(&root_id.to_le_bytes());
        out[8..16].copy_from_slice(&height.to_le_bytes());
        out[16..24].copy_from_slice(&(vals.len() as u64).to_le_bytes());
        out
    }

    fn mk_u64_deque(&mut self, vals: &[u64], cap: usize, head: usize) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut buf = vec![0u8; cap * 8];
        for (i, v) in vals.iter().enumerate() {
            let slot = (head + i) % cap;
            buf[slot * 8..(slot + 1) * 8].copy_from_slice(&v.to_le_bytes());
        }
        let ptr = self.alloc(buf);
        out[0..8].copy_from_slice(&(cap as u64).to_le_bytes());
        out[8..16].copy_from_slice(&ptr.to_le_bytes());
        out[16..24].copy_from_slice(&(head as u64).to_le_bytes());
        out[24..32].copy_from_slice(&(vals.len() as u64).to_le_bytes());
        out
    }

    fn mk_map(&mut self, entries: &[(&[u8], &[u8])], m: MapLayout) -> [u8; 32] {
        let mut out = [0u8; 32];
        if entries.is_empty() {
            return out;
        }
        let n = entries.len();
        if !self.tree_maps {
            let cap = (n + 2).max(4);
            let head = cap - 1; // force wrap-around across ring boundary
            let mut buf = vec![0u8; cap * m.stride];
            for (i, (k, v)) in entries.iter().enumerate() {
                assert_eq!(k.len(), m.key);
                assert_eq!(v.len(), m.vsize);
                let base = ((head + i) % cap) * m.stride;
                buf[base..base + m.key].copy_from_slice(k);
                buf[base + m.offset..base + m.offset + m.vsize].copy_from_slice(v);
            }
            let ptr = self.alloc(buf);
            out[0..8].copy_from_slice(&(cap as u64).to_le_bytes());
            out[8..16].copy_from_slice(&ptr.to_le_bytes());
            out[16..24].copy_from_slice(&(head as u64).to_le_bytes());
            out[24..32].copy_from_slice(&(n as u64).to_le_bytes());
        } else {
            let parent_idx_off = m.len_off - 2;
            let (root_id, height) = if n >= 3 {
                let root = self.next_id;
                self.next_id += 0x100;
                let mut left = vec![0u8; m.edges];
                left[m.parent..m.parent + 8].copy_from_slice(&root.to_le_bytes());
                left[m.keys..m.keys + m.key].copy_from_slice(entries[0].0);
                left[m.vals..m.vals + m.vsize].copy_from_slice(entries[0].1);
                left[parent_idx_off..parent_idx_off + 2].copy_from_slice(&0u16.to_le_bytes());
                left[m.len_off..m.len_off + 2].copy_from_slice(&1u16.to_le_bytes());
                let left_id = self.alloc(left);

                let mut right = vec![0u8; m.edges];
                right[m.parent..m.parent + 8].copy_from_slice(&root.to_le_bytes());
                for (i, (k, v)) in entries[2..].iter().enumerate() {
                    right[m.keys + i * m.key..m.keys + (i + 1) * m.key].copy_from_slice(k);
                    right[m.vals + i * m.vsize..m.vals + (i + 1) * m.vsize].copy_from_slice(v);
                }
                right[parent_idx_off..parent_idx_off + 2].copy_from_slice(&1u16.to_le_bytes());
                right[m.len_off..m.len_off + 2].copy_from_slice(&((n - 2) as u16).to_le_bytes());
                let right_id = self.alloc(right);

                let mut root_node = vec![0u8; m.edges + 12 * 8];
                root_node[m.keys..m.keys + m.key].copy_from_slice(entries[1].0);
                root_node[m.vals..m.vals + m.vsize].copy_from_slice(entries[1].1);
                root_node[m.len_off..m.len_off + 2].copy_from_slice(&1u16.to_le_bytes());
                root_node[m.edges..m.edges + 8].copy_from_slice(&left_id.to_le_bytes());
                root_node[m.edges + 8..m.edges + 16].copy_from_slice(&right_id.to_le_bytes());
                self.allocs.insert(root, root_node);
                (root, 1u64)
            } else {
                let mut leaf = vec![0u8; m.edges];
                for (i, (k, v)) in entries.iter().enumerate() {
                    leaf[m.keys + i * m.key..m.keys + (i + 1) * m.key].copy_from_slice(k);
                    leaf[m.vals + i * m.vsize..m.vals + (i + 1) * m.vsize].copy_from_slice(v);
                }
                leaf[m.len_off..m.len_off + 2].copy_from_slice(&(n as u16).to_le_bytes());
                (self.alloc(leaf), 0u64)
            };
            out[0..8].copy_from_slice(&NICHE_NONE.to_le_bytes());
            out[8..16].copy_from_slice(&root_id.to_le_bytes());
            out[16..24].copy_from_slice(&height.to_le_bytes());
            out[24..32].copy_from_slice(&(n as u64).to_le_bytes());
        }
        out
    }
}

fn push_path(base: &[u64], idx: u64) -> Vec<u64> {
    let mut p = base.to_vec();
    p.push(idx);
    p
}

/// Build a full 14-child populated `scl` fixture + independent oracle.
fn build_populated_scl(tree_maps: bool) -> (Vec<u8>, FixtureBuilder, ReductionNode) {
    let mut b = FixtureBuilder::new(tree_maps);
    let mut o = Oracle::default();
    let mut scl = vec![0u8; SCL_LEN];

    let mk_deploy_spec = |b: &mut FixtureBuilder, o: &mut Oracle, p: &[u64], tag: u64| -> [u8; 0x90] {
        let mut r = [0u8; 0x90];
        let p0 = push_path(p, 0);
        let p00 = push_path(&p0, 0);
        for (i, label) in [(0usize, format!("a{tag}")), (1, format!("b{tag}"))] {
            let s_hdr = b.mk_string(&label);
            let q = 7000 + tag * 10 + i as u64;
            r[i * 0x20..i * 0x20 + 0x18].copy_from_slice(&s_hdr);
            r[i * 0x20 + 0x18..i * 0x20 + 0x20].copy_from_slice(&q.to_le_bytes());
            o.qword(&push_path(&p00, 0), q);
            o.string(&push_path(&p00, 1), &label);
        }
        o.qword(&push_path(&p0, 1), 2);
        let s1 = format!("name{tag}");
        let s2 = format!("desc{tag}");
        r[0x40..0x58].copy_from_slice(&b.mk_string(&s1));
        r[0x58..0x70].copy_from_slice(&b.mk_string(&s2));
        let f64_bits = 0x3ff0_0000_0000_0000u64 + tag;
        r[0x70..0x78].copy_from_slice(&f64_bits.to_le_bytes());
        o.string(&push_path(p, 1), &s1);
        o.string(&push_path(p, 2), &s2);
        let p3 = push_path(p, 3);
        if tag % 2 == 1 {
            let addr = [0x40 + tag as u8; 20];
            r[0x78] = 1;
            r[0x79..0x79 + 20].copy_from_slice(&addr);
            o.put(&push_path(&p3, 0), &addr);
            o.qword(&push_path(&p3, 1), 1);
        } else {
            r[0x78] = 0;
            o.qword(&push_path(&p3, 1), 0);
        }
        o.qword(&push_path(p, 4), f64_bits);
        r
    };

    // ===== [0] SpotMeta (+0x010, 0x360 B) =====
    let mut meta = vec![0u8; 0x360];

    // [0.0] Vec<([u64; 2], PackedDateTime)> (+0x000, stride 0x20)
    let mut pc_rows = Vec::new();
    for (i, (a, c, yr, ord, sc, fr)) in [
        (10u64, 11u64, 2024i32, 60i32, 123u32, 456u32),
        (20, 21, 1969, 365, 86_399, 999),
    ]
    .into_iter()
    .enumerate()
    {
        let mut row = vec![0u8; 0x20];
        let clk = pack_clock(yr, ord, sc, fr, (i as u32) | 0xa);
        row[0..8].copy_from_slice(&a.to_le_bytes());
        row[8..16].copy_from_slice(&c.to_le_bytes());
        row[0x10..0x1c].copy_from_slice(&clk);
        row[0x1c..0x20].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // unread pad
        pc_rows.push(row);
        o.qword(&[0, 0, 0, 0, 0], a);
        o.qword(&[0, 0, 0, 0, 0], c);
        o.qword(&[0, 0, 0, 0, 1], 2);
        o.clock(&[0, 0, 0, 1], clk);
    }
    meta[0x0..0x18].copy_from_slice(&b.mk_vec(&pc_rows));
    o.qword(&[0, 0, 1], pc_rows.len() as u64);

    // [0.1] Vec<0x158B> token_info (+0x018): row 0 all Options None, row 1 all Options Some
    let mut ti0 = vec![0u8; 0x158];
    ti0[0x30..0x48].copy_from_slice(&b.mk_string("USDC"));
    ti0[0x48] = 6;
    ti0[0x49] = 8;
    ti0[0x68..0x70].copy_from_slice(&NICHE_NONE.to_le_bytes()); // [7] None
    ti0[0x80..0x88].copy_from_slice(&NICHE_NONE.to_le_bytes()); // [12] None
    ti0[0xf0..0xf8].copy_from_slice(&1000u64.to_le_bytes());
    ti0[0xf8..0x100].copy_from_slice(&1001u64.to_le_bytes());
    ti0[0x118..0x120].copy_from_slice(&1002u64.to_le_bytes());
    let clk0 = pack_clock(2025, 1, 10, 1, 0x3);
    ti0[0x120..0x12c].copy_from_slice(&clk0);
    o.qword(&[0, 1, 0, 0, 1], 0);
    o.string(&[0, 1, 0, 1, 0], "USDC");
    o.byte(&[0, 1, 0, 1, 1], 6);
    o.byte(&[0, 1, 0, 1, 2], 8);
    o.qword(&[0, 1, 0, 2, 1], 0);
    o.clock(&[0, 1, 0, 3], clk0);
    o.unit(&[0, 1, 0, 4], 1000);
    o.qword(&[0, 1, 0, 5], 1001);
    o.qword(&[0, 1, 0, 6, 1], 0);
    o.qword(&[0, 1, 0, 7, 1], 0);
    o.qword(&[0, 1, 0, 8, 1], 0);
    o.qword(&[0, 1, 0, 9, 1], 0);
    o.qword(&[0, 1, 0, 10], 1002);
    o.qword(&[0, 1, 0, 11, 1], 0);
    o.qword(&[0, 1, 0, 12, 1], 0);

    let mut ti1 = vec![0u8; 0x158];
    ti1[0..4].copy_from_slice(&1u32.to_le_bytes());
    ti1[4..8].copy_from_slice(&0xcafe_babeu32.to_le_bytes()); // unread pad
    ti1[8..16].copy_from_slice(&2000u64.to_le_bytes()); // [8] Some(unit(2000))
    ti1[0x10..0x14].copy_from_slice(&1u32.to_le_bytes());
    ti1[0x18..0x30].copy_from_slice(&b.mk_addr_set(&[[0x11; 20], [0x12; 20]], false)); // [11]
    ti1[0x30..0x48].copy_from_slice(&b.mk_string("HYPE"));
    ti1[0x48] = 2;
    ti1[0x49] = 18;
    ti1[0x50..0x68].copy_from_slice(&b.mk_vec(&[77u64.to_le_bytes().to_vec(), 88u64.to_le_bytes().to_vec()]));
    ti1[0x68..0x80].copy_from_slice(&b.mk_string("full-name")); // [7] Some
    ti1[0x80..0x98].copy_from_slice(&b.mk_string("desc0"));
    ti1[0x98..0xb0].copy_from_slice(&b.mk_string("desc1"));
    let s_v0 = b.mk_string("v0").to_vec();
    let s_v1 = b.mk_string("").to_vec();
    ti1[0xb0..0xc8].copy_from_slice(&b.mk_vec(&[s_v0, s_v1]));
    ti1[0xc8..0xe0].copy_from_slice(&b.mk_string("opt-inner"));
    let clk12 = pack_clock(2026, 42, 999, 123, 0x5);
    ti1[0xe0..0xec].copy_from_slice(&clk12);
    ti1[0xf0..0xf8].copy_from_slice(&2001u64.to_le_bytes());
    ti1[0xf8..0x100].copy_from_slice(&2002u64.to_le_bytes());
    ti1[0x100..0x118].copy_from_slice(&b.mk_addr_set(&[[0x21; 20]], false));
    ti1[0x118..0x120].copy_from_slice(&2003u64.to_le_bytes());
    let clk1 = pack_clock(2025, 2, 20, 2, 0x7);
    ti1[0x120..0x12c].copy_from_slice(&clk1);
    ti1[0x12c] = 1;
    ti1[0x12d..0x141].copy_from_slice(&[0x22; 20]);
    ti1[0x141] = 0xab;
    ti1[0x142] = 1;
    ti1[0x143..0x157].copy_from_slice(&[0x23; 20]);
    o.put(&[0, 1, 0, 0, 0], &[0x23; 20]);
    o.qword(&[0, 1, 0, 0, 1], 1);
    o.string(&[0, 1, 0, 1, 0], "HYPE");
    o.byte(&[0, 1, 0, 1, 1], 2);
    o.byte(&[0, 1, 0, 1, 2], 18);
    o.qword(&[0, 1, 0, 2, 0], 77);
    o.qword(&[0, 1, 0, 2, 0], 88);
    o.qword(&[0, 1, 0, 2, 1], 2);
    o.clock(&[0, 1, 0, 3], clk1);
    o.unit(&[0, 1, 0, 4], 2001);
    o.qword(&[0, 1, 0, 5], 2002);
    o.put(&[0, 1, 0, 6, 0, 0], &[0x22; 20]);
    o.byte(&[0, 1, 0, 6, 0, 1], 0xab);
    o.qword(&[0, 1, 0, 6, 1], 1);
    o.string(&[0, 1, 0, 7, 0], "full-name");
    o.qword(&[0, 1, 0, 7, 1], 1);
    o.unit(&[0, 1, 0, 8, 0], 2000);
    o.qword(&[0, 1, 0, 8, 1], 1);
    o.put(&[0, 1, 0, 9, 0], &[0x21; 20]);
    o.qword(&[0, 1, 0, 9, 1], 1);
    o.qword(&[0, 1, 0, 10], 2003);
    o.put(&[0, 1, 0, 11, 0, 0], &[0x11; 20]);
    o.put(&[0, 1, 0, 11, 0, 0], &[0x12; 20]);
    o.qword(&[0, 1, 0, 11, 0, 1], 2);
    o.qword(&[0, 1, 0, 11, 1], 1);
    o.clock(&[0, 1, 0, 12, 0, 0], clk12);
    o.string(&[0, 1, 0, 12, 0, 1], "desc0");
    o.string(&[0, 1, 0, 12, 0, 2], "desc1");
    o.string(&[0, 1, 0, 12, 0, 3, 0], "opt-inner");
    o.qword(&[0, 1, 0, 12, 0, 3, 1], 1);
    o.string(&[0, 1, 0, 12, 0, 4, 0], "v0");
    o.string(&[0, 1, 0, 12, 0, 4, 0], "");
    o.qword(&[0, 1, 0, 12, 0, 4, 1], 2);
    o.qword(&[0, 1, 0, 12, 1], 1);

    meta[0x18..0x30].copy_from_slice(&b.mk_vec(&[ti0, ti1]));
    o.qword(&[0, 1, 1], 2);

    // [0.2] Map<[u8; 16], u64> (+0x268) — 3 entries so tree mode builds height-1 3-node B-tree!
    let k16a = [0x01; 16];
    let k16b = [0x02; 16];
    let k16c = [0x03; 16];
    let v16a = 101u64.to_le_bytes();
    let v16b = 102u64.to_le_bytes();
    let v16c = 103u64.to_le_bytes();
    meta[0x268..0x288].copy_from_slice(&b.mk_map(
        &[(&k16a, &v16a), (&k16b, &v16b), (&k16c, &v16c)],
        M_BYTES16,
    ));
    for (k, v) in [(k16a, 101u64), (k16b, 102), (k16c, 103)] {
        o.put(&[0, 2, 0], &k);
        o.qword(&[0, 2, 1], v);
    }
    o.qword(&[0, 2, 2], 3);

    // [0.3] Vec<u64> (+0x030)
    meta[0x30..0x48].copy_from_slice(&b.mk_vec(&[
        301u64.to_le_bytes().to_vec(),
        302u64.to_le_bytes().to_vec(),
    ]));
    o.qword(&[0, 3, 0], 301);
    o.qword(&[0, 3, 0], 302);
    o.qword(&[0, 3, 1], 2);

    // [0.4] bool (+0x358)
    meta[0x358] = 1;
    o.byte(&[0, 4], 1);

    // [0.5] Map<u64, unit> (+0x288)
    let u5k0 = 5u64.to_le_bytes();
    let u5v0 = 55u64.to_le_bytes();
    let u5k1 = 6u64.to_le_bytes();
    let u5v1 = 66u64.to_le_bytes();
    meta[0x288..0x2a8].copy_from_slice(&b.mk_map(&[(&u5k0, &u5v0), (&u5k1, &u5v1)], M_U64_UNIT));
    o.qword(&[0, 5, 0], 5);
    o.unit(&[0, 5, 1], 55);
    o.qword(&[0, 5, 0], 6);
    o.unit(&[0, 5, 1], 66);
    o.qword(&[0, 5, 2], 2);

    // [0.6] BTreeSet<u64> (+0x328, height-1 3-node!)
    meta[0x328..0x340].copy_from_slice(&b.mk_u64_set(&[10, 20, 30], true));
    for v in [10u64, 20, 30] {
        o.qword(&[0, 6, 0], v);
    }
    o.qword(&[0, 6, 1], 3);

    // [0.7] Map<String, Address> (+0x2a8)
    let s7a = b.mk_string("alpha");
    let s7b = b.mk_string("beta");
    meta[0x2a8..0x2c8].copy_from_slice(&b.mk_map(&[(&s7a, &[0x31; 20]), (&s7b, &[0x32; 20])], M_STR_ADDR));
    o.string(&[0, 7, 0], "alpha");
    o.put(&[0, 7, 1], &[0x31; 20]);
    o.string(&[0, 7, 0], "beta");
    o.put(&[0, 7, 1], &[0x32; 20]);
    o.qword(&[0, 7, 2], 2);

    // [0.8] Map<u64, PackedDateTime> (+0x2c8)
    let k8 = 88u64.to_le_bytes();
    let c8 = pack_clock(2025, 100, 42, 7, 0xf);
    meta[0x2c8..0x2e8].copy_from_slice(&b.mk_map(&[(&k8, &c8)], M_U64_CLOCK));
    o.qword(&[0, 8, 0], 88);
    o.clock(&[0, 8, 1], c8);
    o.qword(&[0, 8, 2], 1);

    // [0.9] BTreeSet<u64> (+0x340)
    meta[0x340..0x358].copy_from_slice(&b.mk_u64_set(&[99], false));
    o.qword(&[0, 9, 0], 99);
    o.qword(&[0, 9, 1], 1);

    // [0.10] Map<u64, 2-arm enum> (+0x2e8)
    let k10a = 1u64.to_le_bytes();
    let k10b = 2u64.to_le_bytes();
    meta[0x2e8..0x308].copy_from_slice(&b.mk_map(&[(&k10a, &[0u8]), (&k10b, &[1u8])], M_U64_ENUM2));
    o.qword(&[0, 10, 0], 1);
    o.qword(&[0, 10, 1, 0], 0);
    o.qword(&[0, 10, 0], 2);
    o.qword(&[0, 10, 1, 0], 1);
    o.qword(&[0, 10, 2], 2);

    // [0.11] 0x1d8B 21-child struct (+0x048)
    let mut dep = vec![0u8; 0x1d8];
    for (idx, off) in [
        (0u64, 0x160usize), (1, 0x168), (2, 0x170), (4, 0x178), (5, 0x180),
        (7, 0x188), (8, 0x190), (9, 0x198), (10, 0x1a0), (11, 0x1a8), (12, 0x1b0),
    ] {
        let val = 1100 + idx;
        dep[off..off + 8].copy_from_slice(&val.to_le_bytes());
        o.qword(&[0, 11, idx], val);
    }
    for (idx, off, val) in [(3u64, 0x1d0usize, 1u8), (6, 0x1d1, 0), (13, 0x1d2, 1)] {
        dep[off] = val;
        o.byte(&[0, 11, idx], val);
    }

    // [0.11.14] Wrapper -> Map<String, 0x80B> covering ALL 3 niche arms of 0x43d9e90!
    let mut out_entries: Vec<([u8; 24], [u8; 0x80])> = Vec::new();
    for (arm, key_str) in [(0u64, "k0"), (1, "k1"), (2, "k2")] {
        let mut val = [0u8; 0x80];
        let s_a = format!("sa{arm}");
        let s_b = format!("sb{arm}");
        val[0x0..0x18].copy_from_slice(&b.mk_string(&s_a));
        val[0x18..0x30].copy_from_slice(&b.mk_string(&s_b));
        let ek_str = format!("e{arm}");
        let ek_hdr = b.mk_string(&ek_str);
        let etag = [(arm * 2) as u8];
        val[0x30..0x50].copy_from_slice(&b.mk_map(&[(&ek_hdr, &etag)], M_STR_ENUM7));
        if arm == 0 {
            val[0x50..0x68].copy_from_slice(&b.mk_string("p0"));
            val[0x68..0x80].copy_from_slice(&b.mk_string("p1"));
            o.string(&[0, 11, 14, 0, 1, 0, 0, 0], "p0");
            o.string(&[0, 11, 14, 0, 1, 0, 0, 0], "p1");
            o.qword(&[0, 11, 14, 0, 1, 0, 0, 1], 2);
            o.qword(&[0, 11, 14, 0, 1, 0, 2], 0);
        } else if arm == 1 {
            val[0x50..0x58].copy_from_slice(&NICHE_NONE.to_le_bytes());
            o.qword(&[0, 11, 14, 0, 1, 0, 2], 1);
        } else {
            val[0x50..0x58].copy_from_slice(&(NICHE_NONE + 1).to_le_bytes());
            val[0x58..0x70].copy_from_slice(&b.mk_string("arm2str"));
            o.string(&[0, 11, 14, 0, 1, 0, 1], "arm2str");
            o.qword(&[0, 11, 14, 0, 1, 0, 2], 2);
        }
        o.string(&[0, 11, 14, 0, 0], key_str);
        o.string(&[0, 11, 14, 0, 1, 1], &s_a);
        o.string(&[0, 11, 14, 0, 1, 2], &s_b);
        o.string(&[0, 11, 14, 0, 1, 3, 0], &ek_str);
        o.qword(&[0, 11, 14, 0, 1, 3, 1, 0], arm * 2);
        o.qword(&[0, 11, 14, 0, 1, 3, 2], 1);
        out_entries.push((b.mk_string(key_str), val));
    }
    let out_refs: Vec<(&[u8], &[u8])> = out_entries.iter().map(|(k, v)| (&k[..], &v[..])).collect();
    dep[0x120..0x140].copy_from_slice(&b.mk_map(&out_refs, M_STR_OUTCOME));
    o.qword(&[0, 11, 14, 0, 2], 3);

    // [0.11.15] Map<Address, 0x50B> (+0x140)
    let mut dv = [0u8; 0x50];
    dv[0x0..0x18].copy_from_slice(&b.mk_string("d15"));
    let set15 = b.mk_addr_set(&[[0x51; 20]], false);
    dv[0x18..0x38].copy_from_slice(&b.mk_map(&[(&[3u8], &set15)], M_ENUM5_SET));
    dv[0x38..0x40].copy_from_slice(&1500u64.to_le_bytes());
    let clk15 = pack_clock(2025, 200, 10, 20, 0x9);
    dv[0x40..0x4c].copy_from_slice(&clk15);
    dv[0x4c] = 1;
    dep[0x140..0x160].copy_from_slice(&b.mk_map(&[(&[0x50; 20], &dv)], M_ADDR_DEPLOY));
    o.put(&[0, 11, 15, 0], &[0x50; 20]);
    o.clock(&[0, 11, 15, 1, 0], clk15);
    o.qword(&[0, 11, 15, 1, 1], 1500);
    o.string(&[0, 11, 15, 1, 2], "d15");
    o.byte(&[0, 11, 15, 1, 3], 1);
    o.qword(&[0, 11, 15, 1, 4, 0, 0], 3);
    o.put(&[0, 11, 15, 1, 4, 1, 0], &[0x51; 20]);
    o.qword(&[0, 11, 15, 1, 4, 1, 1], 1);
    o.qword(&[0, 11, 15, 1, 4, 2], 1);
    o.qword(&[0, 11, 15, 2], 1);

    // [0.11.16] BTreeSet<u64> (+0x1b8)
    dep[0x1b8..0x1d0].copy_from_slice(&b.mk_u64_set(&[160, 161], false));
    o.qword(&[0, 11, 16, 0], 160);
    o.qword(&[0, 11, 16, 0], 161);
    o.qword(&[0, 11, 16, 1], 2);

    // [0.11.17] & [0.11.18] u64 -> u64 tables (+0x000, +0x048)
    let mut r17 = vec![0u8; 0x18];
    r17[0..8].copy_from_slice(&0x1111u64.to_le_bytes()); // unread hash
    r17[8..16].copy_from_slice(&170u64.to_le_bytes());
    r17[16..24].copy_from_slice(&171u64.to_le_bytes());
    dep[0x0..0x48].copy_from_slice(&b.mk_table(&[r17]));
    o.qword(&[0, 11, 17, 0], 170);
    o.qword(&[0, 11, 17, 1], 171);
    o.qword(&[0, 11, 17, 2], 1);

    let mut r18 = vec![0u8; 0x18];
    r18[0..8].copy_from_slice(&0x2222u64.to_le_bytes());
    r18[8..16].copy_from_slice(&180u64.to_le_bytes());
    r18[16..24].copy_from_slice(&181u64.to_le_bytes());
    dep[0x48..0x90].copy_from_slice(&b.mk_table(&[r18]));
    o.qword(&[0, 11, 18, 0], 180);
    o.qword(&[0, 11, 18, 1], 181);
    o.qword(&[0, 11, 18, 2], 1);

    // [0.11.19] u64 -> 0x3b83570 table (+0x090)
    let mut r19a = vec![0u8; 0xa0];
    r19a[0..0x90].copy_from_slice(&mk_deploy_spec(&mut b, &mut o, &[0, 11, 19, 1], 0));
    r19a[0x98..0xa0].copy_from_slice(&190u64.to_le_bytes());
    let mut r19b = vec![0u8; 0xa0];
    r19b[0..0x90].copy_from_slice(&mk_deploy_spec(&mut b, &mut o, &[0, 11, 19, 1], 1));
    r19b[0x98..0xa0].copy_from_slice(&191u64.to_le_bytes());
    dep[0x90..0xd8].copy_from_slice(&b.mk_table(&[r19a, r19b]));
    o.qword(&[0, 11, 19, 0], 190);
    o.qword(&[0, 11, 19, 0], 191);
    o.qword(&[0, 11, 19, 2], 2);

    // [0.11.20] u64 -> 0x3b83f80 table (+0x0d8)
    let mut r20 = vec![0u8; 0x78];
    r20[0..0x18].copy_from_slice(&b.mk_string("u20a"));
    r20[0x18..0x30].copy_from_slice(&b.mk_string("u20b"));
    r20[0x30..0x38].copy_from_slice(&2020u64.to_le_bytes());
    r20[0x38..0x50].copy_from_slice(&b.mk_u64_set(&[201], false));
    r20[0x50..0x68].copy_from_slice(&b.mk_u64_set(&[202, 203], false));
    r20[0x70..0x78].copy_from_slice(&200u64.to_le_bytes());
    dep[0xd8..0x120].copy_from_slice(&b.mk_table(&[r20]));
    o.qword(&[0, 11, 20, 0], 200);
    o.string(&[0, 11, 20, 1, 0], "u20a");
    o.string(&[0, 11, 20, 1, 1], "u20b");
    o.qword(&[0, 11, 20, 1, 2], 2020);
    o.qword(&[0, 11, 20, 1, 3, 0], 201);
    o.qword(&[0, 11, 20, 1, 3, 1], 1);
    o.qword(&[0, 11, 20, 1, 4, 0], 202);
    o.qword(&[0, 11, 20, 1, 4, 0], 203);
    o.qword(&[0, 11, 20, 1, 4, 1], 2);
    o.qword(&[0, 11, 20, 2], 1);

    meta[0x48..0x220].copy_from_slice(&dep);

    // [0.12] Map<u64, 0xa0B> (+0x308)
    let mut sv = [0u8; 0xa0];
    let d12a = pack_date(2025, 10, 0x3);
    let d12b = pack_date(2025, 11, 0x5);
    let dv12 = 1201u64.to_le_bytes();
    sv[0x0..0x20].copy_from_slice(&b.mk_map(&[(&d12a, &dv12)], M_DATE_UNIT));
    let mut srow = [0u8; 0x20];
    srow[0..8].copy_from_slice(&1210u64.to_le_bytes());
    srow[8..16].copy_from_slice(&1211u64.to_le_bytes());
    srow[16..24].copy_from_slice(&1212u64.to_le_bytes());
    srow[24] = 1;
    sv[0x20..0x40].copy_from_slice(&b.mk_map(&[(&d12b, &srow)], M_DATE_SROW));
    sv[0x40..0x48].copy_from_slice(&1202u64.to_le_bytes());
    sv[0x48..0x5c].copy_from_slice(&[0x61; 20]);
    sv[0x5c..0x70].copy_from_slice(&[0x62; 20]);
    sv[0x70..0x84].copy_from_slice(&[0x63; 20]);
    sv[0x84..0x98].copy_from_slice(&[0x64; 20]);
    sv[0x98] = 1;
    let k12 = 12u64.to_le_bytes();
    meta[0x308..0x328].copy_from_slice(&b.mk_map(&[(&k12, &sv)], M_U64_STATS));
    o.qword(&[0, 12, 0], 12);
    o.put(&[0, 12, 1, 0], &[0x61; 20]);
    o.put(&[0, 12, 1, 1], &[0x62; 20]);
    o.put(&[0, 12, 1, 2], &[0x63; 20]);
    o.put(&[0, 12, 1, 3], &[0x64; 20]);
    o.byte(&[0, 12, 1, 4], 1);
    o.date(&[0, 12, 1, 5, 0], d12a);
    o.unit(&[0, 12, 1, 5, 1], 1201);
    o.qword(&[0, 12, 1, 5, 2], 1);
    o.unit(&[0, 12, 1, 6], 1202);
    o.date(&[0, 12, 1, 7, 0], d12b);
    o.unit(&[0, 12, 1, 7, 1, 0], 1210);
    o.qword(&[0, 12, 1, 7, 1, 1], 1211);
    o.unit(&[0, 12, 1, 7, 1, 2], 1212);
    o.byte(&[0, 12, 1, 7, 1, 3], 1);
    o.qword(&[0, 12, 1, 7, 2], 1);
    o.qword(&[0, 12, 2], 1);

    // [0.13] Table Address -> String (+0x220)
    let mut r13 = vec![0u8; 0x38];
    r13[0..0x18].copy_from_slice(&b.mk_string("meta13"));
    r13[0x18..0x20].copy_from_slice(&0x5555u64.to_le_bytes()); // unread hash
    r13[0x20..0x34].copy_from_slice(&[0x65; 20]);
    meta[0x220..0x268].copy_from_slice(&b.mk_table(&[r13]));
    o.put(&[0, 13, 0], &[0x65; 20]);
    o.string(&[0, 13, 1], "meta13");
    o.qword(&[0, 13, 2], 1);

    scl[0x10..0x370].copy_from_slice(&meta);

    // ===== [1] user_states Table (+0x370) =====
    let mut ur = vec![0u8; 0x70];
    let tk = 7u64.to_le_bytes();
    let mut tv = [0u8; 0x18];
    tv[0..8].copy_from_slice(&701u64.to_le_bytes());
    tv[8..16].copy_from_slice(&702u64.to_le_bytes());
    tv[16..24].copy_from_slice(&703u64.to_le_bytes());
    ur[0x0..0x20].copy_from_slice(&b.mk_map(&[(&tk, &tv)], M_U64_TRIPLE));
    let ud = pack_date(2025, 50, 0x2);
    let mut upair = [0u8; 0x10];
    upair[0..8].copy_from_slice(&801u64.to_le_bytes());
    upair[8..16].copy_from_slice(&802u64.to_le_bytes());
    ur[0x20..0x40].copy_from_slice(&b.mk_map(&[(&ud, &upair)], M_DATE_PAIR));
    ur[0x40..0x48].copy_from_slice(&901u64.to_le_bytes());
    ur[0x48..0x50].copy_from_slice(&902u64.to_le_bytes());
    ur[0x50..0x58].copy_from_slice(&0x9999u64.to_le_bytes()); // unread hash
    ur[0x58..0x6c].copy_from_slice(&[0x71; 20]);
    scl[0x370..0x3b8].copy_from_slice(&b.mk_table(&[ur]));
    o.put(&[1, 0], &[0x71; 20]);
    o.qword(&[1, 1, 0, 0], 7);
    o.unit(&[1, 1, 0, 1, 0], 701);
    o.unit(&[1, 1, 0, 1, 1], 702);
    o.unit(&[1, 1, 0, 1, 2], 703);
    o.qword(&[1, 1, 0, 2], 1);
    o.date(&[1, 1, 1, 0], ud);
    o.qword(&[1, 1, 1, 1, 0], 801);
    o.qword(&[1, 1, 1, 1, 1], 802);
    o.qword(&[1, 1, 1, 2], 1);
    o.qword(&[1, 1, 2, 0], 901);
    o.qword(&[1, 1, 2, 1], 902);
    o.qword(&[1, 2], 1);

    // ===== [2] Date -> (u64, u64) (+0x4d0) =====
    let d2a = pack_date(2024, 1, 0x1);
    let d2b = pack_date(2024, 2, 0x2);
    let d2c = pack_date(2024, 3, 0x3);
    let mut p2a = [0u8; 16];
    p2a[0..8].copy_from_slice(&21u64.to_le_bytes());
    p2a[8..16].copy_from_slice(&22u64.to_le_bytes());
    let mut p2b = [0u8; 16];
    p2b[0..8].copy_from_slice(&23u64.to_le_bytes());
    p2b[8..16].copy_from_slice(&24u64.to_le_bytes());
    let mut p2c = [0u8; 16];
    p2c[0..8].copy_from_slice(&25u64.to_le_bytes());
    p2c[8..16].copy_from_slice(&26u64.to_le_bytes());
    scl[0x4d0..0x4f0].copy_from_slice(&b.mk_map(&[(&d2a, &p2a), (&d2b, &p2b), (&d2c, &p2c)], M_DATE_PAIR));
    for (d, a, c) in [(d2a, 21u64, 22u64), (d2b, 23, 24), (d2c, 25, 26)] {
        o.date(&[2, 0], d);
        o.qword(&[2, 1, 0], a);
        o.qword(&[2, 1, 1], c);
    }
    o.qword(&[2, 2], 3);

    // ===== [3] u64 -> 0x58B (+0x4f0) =====
    let mut h3 = [0u8; 0x58];
    let v301 = 301u64.to_le_bytes();
    h3[0x0..0x20].copy_from_slice(&b.mk_map(&[(&[0x81; 20], &v301)], M_ADDR_UNIT));
    let k302 = 302u64.to_le_bytes();
    let v303 = 303u64.to_le_bytes();
    h3[0x20..0x40].copy_from_slice(&b.mk_map(&[(&k302, &v303)], M_U64_UNIT));
    h3[0x40..0x58].copy_from_slice(&b.mk_addr_set(&[[0x82; 20]], false));
    let k3 = 3u64.to_le_bytes();
    scl[0x4f0..0x510].copy_from_slice(&b.mk_map(&[(&k3, &h3)], M_HOLDINGS));
    o.qword(&[3, 0], 3);
    o.put(&[3, 1, 0, 0], &[0x81; 20]);
    o.unit(&[3, 1, 0, 1], 301);
    o.qword(&[3, 1, 0, 2], 1);
    o.qword(&[3, 1, 1, 0], 302);
    o.unit(&[3, 1, 1, 1], 303);
    o.qword(&[3, 1, 1, 2], 1);
    o.put(&[3, 1, 2, 0], &[0x82; 20]);
    o.qword(&[3, 1, 2, 1], 1);
    o.qword(&[3, 2], 1);

    // ===== [4] & [5] u64 -> unit (+0x510, +0x530) =====
    let k40 = 40u64.to_le_bytes();
    let v400 = 400u64.to_le_bytes();
    scl[0x510..0x530].copy_from_slice(&b.mk_map(&[(&k40, &v400)], M_U64_UNIT));
    o.qword(&[4, 0], 40);
    o.unit(&[4, 1], 400);
    o.qword(&[4, 2], 1);

    let k50 = 50u64.to_le_bytes();
    let v500 = 500u64.to_le_bytes();
    scl[0x530..0x550].copy_from_slice(&b.mk_map(&[(&k50, &v500)], M_U64_UNIT));
    o.qword(&[5, 0], 50);
    o.unit(&[5, 1], 500);
    o.qword(&[5, 2], 1);

    // ===== [6] Option<u64> (+0x000) = Some(6666) =====
    scl[0..4].copy_from_slice(&1u32.to_le_bytes());
    scl[4..8].copy_from_slice(&0xdead_beefu32.to_le_bytes()); // unread upper tag dword
    scl[8..16].copy_from_slice(&6666u64.to_le_bytes());
    o.qword(&[6, 0], 6666);
    o.qword(&[6, 1], 1);

    // ===== [7] BTreeSet<Address> (+0x5c8, height-1 3-node!) =====
    scl[0x5c8..0x5e0].copy_from_slice(&b.mk_addr_set(&[[0x91; 20], [0x92; 20], [0x93; 20]], true));
    o.put(&[7, 0], &[0x91; 20]);
    o.put(&[7, 0], &[0x92; 20]);
    o.put(&[7, 0], &[0x93; 20]);
    o.qword(&[7, 1], 3);

    // ===== [8] Address -> Map<u64, unit> (+0x550) =====
    let k81 = 81u64.to_le_bytes();
    let v801 = 801u64.to_le_bytes();
    let inner8 = b.mk_map(&[(&k81, &v801)], M_U64_UNIT);
    scl[0x550..0x570].copy_from_slice(&b.mk_map(&[(&[0xa1; 20], &inner8)], M_ADDR_INNER));
    o.put(&[8, 0], &[0xa1; 20]);
    o.qword(&[8, 1, 0], 81);
    o.unit(&[8, 1, 1], 801);
    o.qword(&[8, 1, 2], 1);
    o.qword(&[8, 2], 1);

    // ===== [9] (u64, PackedDateTime) (+0x5b0) =====
    let c9 = pack_clock(2000, 60, 86_399, 0x1234_5678, 0xf);
    scl[0x5b0..0x5b8].copy_from_slice(&9999u64.to_le_bytes());
    scl[0x5b8..0x5c4].copy_from_slice(&c9);
    scl[0x5c4..0x5c8].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]); // unread tail pad
    o.qword(&[9, 0], 9999);
    o.clock(&[9, 1], c9);

    // ===== [10] Niche Option<(u64, NonZeroU64)> (+0x5e0) = Some (reversed: [0]=+8, [1]=+0) =====
    scl[0x5e0..0x5e8].copy_from_slice(&1001u64.to_le_bytes());
    scl[0x5e8..0x5f0].copy_from_slice(&1002u64.to_le_bytes());
    o.qword(&[10, 0, 0], 1002);
    o.qword(&[10, 0, 1], 1001);
    o.qword(&[10, 1], 1);

    // ===== [11] u64 -> (Address, u8) (+0x570) =====
    let k110 = 110u64.to_le_bytes();
    let mut v110 = [0u8; 0x15];
    v110[0..20].copy_from_slice(&[0xb1; 20]);
    v110[20] = 0x7f;
    scl[0x570..0x590].copy_from_slice(&b.mk_map(&[(&k110, &v110)], M_U64_AB));
    o.qword(&[11, 0], 110);
    o.put(&[11, 1, 0], &[0xb1; 20]);
    o.byte(&[11, 1, 1], 0x7f);
    o.qword(&[11, 2], 1);

    // ===== [12] Address -> BTreeSet<u64> (+0x590) =====
    let s12 = b.mk_u64_set(&[120, 121], false);
    scl[0x590..0x5b0].copy_from_slice(&b.mk_map(&[(&[0xc1; 20], &s12)], M_ADDR_U64SET));
    o.put(&[12, 0], &[0xc1; 20]);
    o.qword(&[12, 1, 0], 120);
    o.qword(&[12, 1, 0], 121);
    o.qword(&[12, 1, 1], 2);
    o.qword(&[12, 2], 1);

    // ===== [13] soh (+0x3b8, 0x118 B) =====
    let mut soh = vec![0u8; 0x118];
    let mut sr0 = vec![0u8; 0xc0];
    sr0[0..0x90].copy_from_slice(&mk_deploy_spec(&mut b, &mut o, &[13, 0, 1, 0], 1));
    sr0[0x90..0xa8].copy_from_slice(&b.mk_string("soh0s"));
    sr0[0xa8..0xb0].copy_from_slice(&0x4000_0000_0000_0000u64.to_le_bytes());
    sr0[0xb8..0xc0].copy_from_slice(&1300u64.to_le_bytes());
    soh[0..0x48].copy_from_slice(&b.mk_table(&[sr0]));
    o.qword(&[13, 0, 0], 1300);
    o.qword(&[13, 0, 1, 1], 0x4000_0000_0000_0000);
    o.string(&[13, 0, 1, 2], "soh0s");
    o.qword(&[13, 0, 2], 1);

    let mut sr1 = vec![0u8; 0x18];
    sr1[0..8].copy_from_slice(&0x777u64.to_le_bytes());
    sr1[8..16].copy_from_slice(&1310u64.to_le_bytes());
    sr1[16..24].copy_from_slice(&1311u64.to_le_bytes());
    soh[0x48..0x90].copy_from_slice(&b.mk_table(&[sr1]));
    o.qword(&[13, 1, 0], 1310);
    o.qword(&[13, 1, 1], 1311);
    o.qword(&[13, 1, 2], 1);

    let mut sr2 = vec![0u8; 0x60];
    sr2[0..0x18].copy_from_slice(&b.mk_string("soh2a"));
    sr2[0x18..0x30].copy_from_slice(&b.mk_string("soh2b"));
    sr2[0x30..0x38].copy_from_slice(&1321u64.to_le_bytes());
    sr2[0x38..0x50].copy_from_slice(&b.mk_u64_set(&[1322], false));
    sr2[0x58..0x60].copy_from_slice(&1320u64.to_le_bytes());
    soh[0x90..0xd8].copy_from_slice(&b.mk_table(&[sr2]));
    o.qword(&[13, 2, 0], 1320);
    o.string(&[13, 2, 1, 0], "soh2a");
    o.string(&[13, 2, 1, 1], "soh2b");
    o.qword(&[13, 2, 1, 2], 1321);
    o.qword(&[13, 2, 1, 3, 0], 1322);
    o.qword(&[13, 2, 1, 3, 1], 1);
    o.qword(&[13, 2, 2], 1);

    soh[0xd8..0xf8].copy_from_slice(&b.mk_u64_deque(&[1330, 1331], 4, 3));
    o.qword(&[13, 3, 0], 1330);
    o.qword(&[13, 3, 0], 1331);
    o.qword(&[13, 3, 1], 2);

    soh[0xf8..0x118].copy_from_slice(&b.mk_u64_deque(&[1340, 1341, 1342], 4, 2));
    o.qword(&[13, 4, 0], 1340);
    o.qword(&[13, 4, 0], 1341);
    o.qword(&[13, 4, 0], 1342);
    o.qword(&[13, 4, 1], 3);

    scl[0x3b8..0x4d0].copy_from_slice(&soh);

    let mut image = sealed_empty_image();
    let base = scl_offset();
    image[base..base + SCL_LEN].copy_from_slice(&scl);
    (image, b, o.build())
}

fn missing_slots(rep: &Node115RootReport) -> Vec<&'static str> {
    rep.missing_slots().map(|s| s.field).collect()
}

fn missing_locus(rep: &Node115RootReport) -> Vec<&'static str> {
    rep.missing_locus_children().map(|c| c.field).collect()
}

#[test]
fn zero_and_sealed_images_complete_all_16_locus_children_and_all_59_exchange_slots() {
    assert_eq!(scl_offset(), 0x80);

    // Raw all-zero compact image: all 16/16 Locus children and all 59/59 Exchange slots present!
    let raw = Node115RootReport::from_compact_exchange(&compact_image(), HEIGHT).unwrap();
    assert!(missing_locus(&raw).is_empty());
    assert!(missing_slots(&raw).is_empty());
    assert!(raw.compute_state_root().is_ok());
    let zero_scl = raw.locus_children().nth(2).unwrap().capture.unwrap();
    assert_eq!(count_leaves(zero_scl), 52);
    // Exact 32-byte BLAKE3 reduction root verified by offline execution of #115 0x3bca2d0 + 0x3bca370.
    let zero_scl_root = compute_reduction_node_root(zero_scl).unwrap();
    assert_eq!(
        zero_scl_root,
        [
            0x27, 0xde, 0xc2, 0x7b, 0x80, 0xb8, 0x33, 0x3d,
            0xd8, 0x72, 0x6c, 0x83, 0xbf, 0x60, 0x7c, 0x4b,
            0x7b, 0x47, 0x04, 0x44, 0xb4, 0xf3, 0x27, 0x10,
            0x25, 0x38, 0x85, 0x56, 0xf1, 0x01, 0x9c, 0x57,
        ]
    );

    // Sealed-header compact image: ALL 59/59 Exchange slots & ALL 16/16 Locus children present!
    let sealed_img = sealed_empty_image();
    let sealed = Node115RootReport::from_compact_exchange(&sealed_img, HEIGHT).unwrap();
    assert!(missing_locus(&sealed).is_empty());
    assert!(missing_slots(&sealed).is_empty());
    assert_eq!(
        sealed.to_string(),
        format!("#115 root inputs complete at height {HEIGHT} (compact Exchange image), 59/59 slots present")
    );
    let root = sealed.compute_state_root().expect("59/59 compact slots should compute state root");

    // Mutating a live byte inside [0.2] scl changes the 32-byte state root.
    let mut live_mut = sealed_img.clone();
    live_mut[0x80 + 0x10 + 0x358] = 1; // [0.4] bool 0 -> 1
    let live_root = Node115RootReport::from_compact_exchange(&live_mut, HEIGHT)
        .unwrap()
        .compute_state_root()
        .unwrap();
    assert_ne!(root, live_root);

    // Mutating unread padding / flag nibbles / None payloads inside scl preserves the exact 32-byte state root.
    let mut pad_mut = sealed_img;
    pad_mut[0x80 + 4..0x80 + 16].fill(0xaa); // [6] upper tag dword + None payload
    pad_mut[0x80 + 0x10 + 0x359..0x80 + 0x10 + 0x360].fill(0xbb); // [0.4] bool tail pad
    pad_mut[0x80 + 0x10 + 0x48 + 0x1d3..0x80 + 0x10 + 0x48 + 0x1d8].fill(0xcc); // [0.11] bool tail pad
    pad_mut[0x80 + 0x5b8] ^= 0x0f; // [9] clock low flag nibble
    pad_mut[0x80 + 0x5c4..0x80 + 0x5c8].fill(0xdd); // [9] clock pair tail pad
    pad_mut[0x80 + 0x5e8..0x80 + 0x5f0].fill(0xee); // [10] None payload
    let pad_root = Node115RootReport::from_compact_exchange(&pad_mut, HEIGHT)
        .unwrap()
        .compute_state_root()
        .unwrap();
    assert_eq!(root, pad_root);
}

#[test]
fn populated_ring_scl_matches_independent_oracle_across_all_14_children_and_ignores_unread_gaps() {
    let (image, builder, expected) = build_populated_scl(false);
    let allocs = builder.borrowed();
    let report = Node115RootReport::from_compact_exchange_with_allocations(&image, HEIGHT, &allocs)
        .unwrap();
    assert!(missing_locus(&report).is_empty());
    assert!(missing_slots(&report).is_empty());

    let got = report.locus_children().nth(2).unwrap().capture.unwrap();
    assert_eq!(got, &expected);
    assert_eq!(count_leaves(got), 236);
    // Exact 32-byte BLAKE3 reduction root verified by offline execution of #115 0x3bca2d0 + 0x3bca370
    // on the identical 236-leaf populated 14-child fixture.
    assert_eq!(
        compute_reduction_node_root(got).unwrap(),
        [
            0x18, 0x78, 0x27, 0x26, 0x8e, 0x0c, 0xfd, 0xc5,
            0xf9, 0xb2, 0x6c, 0xae, 0x97, 0x55, 0xa4, 0xc8,
            0xb5, 0x25, 0x7e, 0xdd, 0xf3, 0x33, 0x58, 0x4d,
            0x6a, 0x4e, 0x0a, 0xa2, 0x00, 0x75, 0x57, 0x07,
        ]
    );
    let root = report.compute_state_root().expect("populated 59/59 state root");

    // Mutate unread padding/flag nibbles in the populated image and verify both scl & state root stay invariant.
    let mut mut_img = image;
    let base = scl_offset();
    mut_img[base + 4..base + 8].fill(0x55); // [6] upper tag dword
    mut_img[base + 0x10 + 0x359..base + 0x10 + 0x360].fill(0x66);
    mut_img[base + 0x10 + 0x48 + 0x1d3..base + 0x10 + 0x48 + 0x1d8].fill(0x77);
    mut_img[base + 0x5b8] ^= 0x0f; // [9] clock flags
    mut_img[base + 0x5c4..base + 0x5c8].fill(0x88);
    let mut_report =
        Node115RootReport::from_compact_exchange_with_allocations(&mut_img, HEIGHT, &allocs)
            .unwrap();
    assert_eq!(mut_report.locus_children().nth(2).unwrap().capture.unwrap(), &expected);
    assert_eq!(mut_report.compute_state_root().unwrap(), root);
}

#[test]
fn tree_backed_maps_across_all_19_iterators_match_ring_fixture_exactly() {
    let (ring_img, ring_b, ring_expected) = build_populated_scl(false);
    let (tree_img, tree_b, tree_expected) = build_populated_scl(true);
    assert_eq!(ring_expected, tree_expected);

    let ring_allocs = ring_b.borrowed();
    let tree_allocs = tree_b.borrowed();
    let ring_rep =
        Node115RootReport::from_compact_exchange_with_allocations(&ring_img, HEIGHT, &ring_allocs)
            .unwrap();
    let tree_rep =
        Node115RootReport::from_compact_exchange_with_allocations(&tree_img, HEIGHT, &tree_allocs)
            .unwrap();

    assert_eq!(
        tree_rep.locus_children().nth(2).unwrap().capture,
        ring_rep.locus_children().nth(2).unwrap().capture
    );
    assert_eq!(
        tree_rep.compute_state_root().unwrap(),
        ring_rep.compute_state_root().unwrap()
    );
}

#[test]
fn local_admission_rejects_malformed_scl_inputs_without_affecting_other_children_or_slots() {
    let base = scl_offset();
    let assert_only_scl_missing = |img: &[u8], allocs: &BTreeMap<u64, &[u8]>, label: &str| {
        let rep = Node115RootReport::from_compact_exchange_with_allocations(img, HEIGHT, allocs)
            .unwrap();
        assert_eq!(missing_locus(&rep), vec!["scl"], "{label}");
        assert_eq!(missing_slots(&rep), vec!["locus"], "{label}");
        assert!(rep.compute_state_root().is_err(), "{label}");
    };

    let empty = BTreeMap::new();
    let sealed = sealed_empty_image();

    // 1. Invalid bools and top-level Option<u64> tag > 1.
    for (rel, val, label) in [
        (0x0, 2u8, "[6] option tag 2"),
        (0x10 + 0x358, 2, "[0.4] bool 2"),
        (0x10 + 0x48 + 0x1d0, 2, "[0.11.3] bool 2"),
        (0x10 + 0x48 + 0x1d1, 2, "[0.11.6] bool 2"),
        (0x10 + 0x48 + 0x1d2, 2, "[0.11.13] bool 2"),
    ] {
        let mut bad = sealed.clone();
        bad[base + rel] = val;
        assert_only_scl_missing(&bad, &empty, label);
    }

    // 2. Missing buffers on non-empty Vec, Table, BTreeSet<u64>, BTreeSet<Address>, VecDeque<u64>.
    for (rel, label) in [
        (0x10 + 0x10, "[0.0] Vec len=1 null ptr"),
        (0x370 + 0x10, "[1] Table len=1 null ptr"),
        (0x10 + 0x328 + 0x10, "[0.6] BTreeSet<u64> count=1 null root"),
        (0x5c8 + 0x10, "[7] BTreeSet<Address> count=1 null root"),
        (0x3b8 + 0xd8 + 0x18, "[13.3] VecDeque<u64> len=1 cap=0"),
    ] {
        let mut bad = sealed.clone();
        bad[base + rel..base + rel + 8].copy_from_slice(&1u64.to_le_bytes());
        assert_only_scl_missing(&bad, &empty, label);
    }

    // 3. VecDeque<u64> local bounds: len > cap and head >= 2 * cap.
    let dq_buf = vec![0u8; 32];
    let mut dq_allocs: BTreeMap<u64, &[u8]> = BTreeMap::new();
    dq_allocs.insert(0x5000, &dq_buf);
    for (cap, head, len, label) in [
        (4u64, 0u64, 5u64, "[13.3] deque len > cap"),
        (4, 8, 1, "[13.3] deque head >= 2*cap"),
    ] {
        let mut bad = sealed.clone();
        let off = base + 0x3b8 + 0xd8;
        bad[off..off + 8].copy_from_slice(&cap.to_le_bytes());
        bad[off + 8..off + 16].copy_from_slice(&0x5000u64.to_le_bytes());
        bad[off + 16..off + 24].copy_from_slice(&head.to_le_bytes());
        bad[off + 24..off + 32].copy_from_slice(&len.to_le_bytes());
        assert_only_scl_missing(&bad, &dq_allocs, label);
    }

    // 4. Duplicate keys in indexed table [13.1] u64 -> u64.
    let mut dup_rows = Vec::new();
    for _ in 0..2 {
        dup_rows.extend_from_slice(&0u64.to_le_bytes());
        dup_rows.extend_from_slice(&42u64.to_le_bytes());
        dup_rows.extend_from_slice(&99u64.to_le_bytes());
    }
    let mut dup_allocs: BTreeMap<u64, &[u8]> = BTreeMap::new();
    dup_allocs.insert(0x6000, &dup_rows);
    let mut dup_img = sealed.clone();
    let t_off = base + 0x3b8 + 0x48;
    dup_img[t_off + 8..t_off + 16].copy_from_slice(&0x6000u64.to_le_bytes());
    dup_img[t_off + 16..t_off + 24].copy_from_slice(&2u64.to_le_bytes());
    dup_img[t_off + 0x30..t_off + 0x38].copy_from_slice(&2u64.to_le_bytes());
    assert_only_scl_missing(&dup_img, &dup_allocs, "[13.1] duplicate table key");

    // 5. Invalid niche > 1<<63 in [0.1][7], invalid 3-arm niche enum tag (1<<63)+2 in [0.11.14],
    //    invalid 2-arm enum tag 2 in [0.10], invalid UTF-8 string in [0.13], duplicate String map key in [0.7].
    let (pop_img, pop_b, _) = build_populated_scl(false);

    // 5a. [0.10] 2-arm enum tag = 2.
    {
        let mut bad_b = pop_b.allocs.clone();
        let ptr = u64::from_le_bytes(pop_img[base + 0x10 + 0x2e8 + 8..base + 0x10 + 0x2e8 + 16].try_into().unwrap());
        let ring = bad_b.get_mut(&ptr).unwrap();
        // ring head is cap - 1 = 3, stride 0x10, val at +8
        ring[3 * 0x10 + 8] = 2;
        let borrowed: BTreeMap<u64, &[u8]> = bad_b.iter().map(|(&k, v)| (k, v.as_slice())).collect();
        assert_only_scl_missing(&pop_img, &borrowed, "[0.10] invalid 2-arm enum tag 2");
    }

    // 5b. [0.1][7] niche Option<String> cap = (1<<63) + 1.
    {
        let mut bad_b = pop_b.allocs.clone();
        let ptr = u64::from_le_bytes(pop_img[base + 0x10 + 0x18 + 8..base + 0x10 + 0x18 + 16].try_into().unwrap());
        let rows = bad_b.get_mut(&ptr).unwrap();
        rows[0x68..0x70].copy_from_slice(&(NICHE_NONE + 1).to_le_bytes());
        let borrowed: BTreeMap<u64, &[u8]> = bad_b.iter().map(|(&k, v)| (k, v.as_slice())).collect();
        assert_only_scl_missing(&pop_img, &borrowed, "[0.1][7] invalid niche cap (1<<63)+1");
    }

    // 5c. [0.11.14] 3-arm niche enum tag = (1<<63) + 2.
    {
        let mut bad_b = pop_b.allocs.clone();
        let ptr = u64::from_le_bytes(
            pop_img[base + 0x10 + 0x48 + 0x120 + 8..base + 0x10 + 0x48 + 0x120 + 16]
                .try_into()
                .unwrap(),
        );
        let ring = bad_b.get_mut(&ptr).unwrap();
        // cap=5, head=4, stride=0x98, val offset=+0x18, enum at +0x50
        ring[4 * 0x98 + 0x18 + 0x50..4 * 0x98 + 0x18 + 0x58]
            .copy_from_slice(&(NICHE_NONE + 2).to_le_bytes());
        let borrowed: BTreeMap<u64, &[u8]> = bad_b.iter().map(|(&k, v)| (k, v.as_slice())).collect();
        assert_only_scl_missing(&pop_img, &borrowed, "[0.11.14] invalid 3-arm niche tag");
    }

    // 5d. [0.13] invalid UTF-8 string bytes.
    {
        let mut bad_b = pop_b.allocs.clone();
        let t_ptr = u64::from_le_bytes(
            pop_img[base + 0x10 + 0x220 + 8..base + 0x10 + 0x220 + 16]
                .try_into()
                .unwrap(),
        );
        let s_ptr = u64::from_le_bytes(bad_b[&t_ptr][8..16].try_into().unwrap());
        bad_b.get_mut(&s_ptr).unwrap()[0] = 0xff;
        let borrowed: BTreeMap<u64, &[u8]> = bad_b.iter().map(|(&k, v)| (k, v.as_slice())).collect();
        assert_only_scl_missing(&pop_img, &borrowed, "[0.13] invalid UTF-8 string");
    }

    // 5e. [0.7] duplicate String map keys with distinct (cap, ptr) headers so ring_maps raw-key
    //     dedup passes and locus_scl::spot_meta's `seen_names` string-content check rejects it.
    {
        let mut bad_b = pop_b.allocs.clone();
        let dup_id = 0xfeed_0001u64;
        bad_b.insert(dup_id, b"alpha".to_vec());
        let ptr = u64::from_le_bytes(
            pop_img[base + 0x10 + 0x2a8 + 8..base + 0x10 + 0x2a8 + 16]
                .try_into()
                .unwrap(),
        );
        let ring = bad_b.get_mut(&ptr).unwrap();
        // cap=4, head=3, stride=0x30: slot 3 is "alpha", slot 0 was "beta" -> point slot 0 at fresh "alpha" alloc.
        ring[0..8].copy_from_slice(&10u64.to_le_bytes());
        ring[8..16].copy_from_slice(&dup_id.to_le_bytes());
        ring[16..24].copy_from_slice(&5u64.to_le_bytes());
        let borrowed: BTreeMap<u64, &[u8]> = bad_b.iter().map(|(&k, v)| (k, v.as_slice())).collect();
        assert_only_scl_missing(&pop_img, &borrowed, "[0.7] duplicate String map key");
    }

    // 5f. Cyclic BTreeSet<u64> on [0.6].
    {
        let mut bad_b = pop_b.allocs.clone();
        let root_id = u64::from_le_bytes(
            pop_img[base + 0x10 + 0x328..base + 0x10 + 0x328 + 8]
                .try_into()
                .unwrap(),
        );
        // Point edge 0 back to root_id to form a cycle.
        bad_b.get_mut(&root_id).unwrap()[0x68..0x70].copy_from_slice(&root_id.to_le_bytes());
        let borrowed: BTreeMap<u64, &[u8]> = bad_b.iter().map(|(&k, v)| (k, v.as_slice())).collect();
        assert_only_scl_missing(&pop_img, &borrowed, "[0.6] cyclic BTreeSet<u64>");
    }
}
