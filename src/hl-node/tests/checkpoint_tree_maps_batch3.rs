//! #115 B-tree map layout parity tests for Slots 8 (`bridge2`) and 10 (`c_staking`).
//!
//! Pinned 32-byte BLAKE3 roots come from offline execution of `artifacts/node/115/hl-node`
//! via `research/work-items/RE-009-i11359-compact-tree-maps-batch3/verify.py`.
use hl_node::checkpoint_root::Node115RootReport;
use node115_abci::abci_hash::{
    CaptureSlot, compute_reduction_node_root, signature_tracker::NATIVE_MAP_TREE_TAG,
};
use std::collections::BTreeMap;

const PINNED_SLOT8_ROOT: &str = "20d655c73e5ddca722cbf67b037cac8b12414a480cccac3621dda0dc75882a88";
const PINNED_SLOT10_ROOT: &str = "b6af68c19f5fe8b54401b531a218a1557c1ab6798852c72f03e2dfd8bd2dc1f6";

type Slots = (usize, usize, usize, usize, usize, usize);
const SLOTS_B_T1_OUT: Slots = (0x2c0, 0, 0x2c8, 72, 0x5e2, 0x5e8);
const SLOTS_B_T23_OUT: Slots = (0x160, 0, 0x168, 72, 0x482, 0x488);
const SLOTS_B_T45_OUT: Slots = (0, 8, 0x60, 40, 0x21a, 0x220);
const SLOTS_B_T123_IN: Slots = (0x420, 0x2c0, 0, 64, 0x42a, 0x430);
const SLOTS_B_T45_IN: Slots = (0x2c0, 0x2cc, 0, 64, 0x2ca, 0x2d0);
const SLOTS_B_HASHES: Slots = (0x160, 0, 0x16c, 0, 0x16a, 0x170);
const SLOTS_B_ADDRS: Slots = (0, 8, 0xe8, 0, 0xe6, 0xe8);
const SLOTS_B_ENTRIES: Slots = (0x2c0, 0, 0x2c8, 40, 0x482, 0x488);
const SLOTS_B_ACCTS: Slots = (0x160, 0x168, 0, 32, 0x246, 0x248);
const SLOTS_B_TIMES: Slots = (0x160, 0, 0x168, 12, 0x1ee, 0x1f0);

const SLOTS_CS_MSC1: Slots = (0xb0, 0xb8, 0, 16, 0x196, 0x198);
const SLOTS_CS_HIST1: Slots = (0, 8, 0x60, 72, 0x37a, 0x380);
const SLOTS_CS_HIST2: Slots = (0, 8, 0x60, 24, 0x16a, 0x170);
const SLOTS_CS_RECS: Slots = (0, 0x3d0, 8, 88, 0x4ae, 0x4b0);
const SLOTS_CS_ADDR32: Slots = (0x160, 0x168, 0, 32, 0x246, 0x248);
const SLOTS_CS_ADDR24: Slots = (0, 0x110, 8, 24, 0x1ee, 0x1f0);
const SLOTS_CS_ADDR40: Slots = (0, 0x1c0, 8, 40, 0x29e, 0x2a0);
const SLOTS_CS_HASHES: Slots = (0x6e0, 0x580, 0, 128, 0x6ea, 0x6f0);
const SLOTS_CS_ATIMES: Slots = (0, 8, 0xe4, 12, 0x16a, 0x170);
const SLOTS_CS_SCHED: Slots = (0, 0x110, 8, 24, 0x196, 0x198);
const SLOTS_CS_BALS: Slots = (0, 0x60, 8, 8, 0x13e, 0x140);
const SLOTS_CS_EVENTS: Slots = (0, 8, 0xe4, 28, 0x21a, 0x220);

fn put_u16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn mk_time(year: i32, day: i32, secs: u32, frac: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    let date = (year << 13) | (day << 4);
    out[0..4].copy_from_slice(&date.to_le_bytes());
    out[4..8].copy_from_slice(&secs.to_le_bytes());
    out[8..12].copy_from_slice(&frac.to_le_bytes());
    out
}

fn mk_five(seed: u8) -> Vec<u8> {
    let mut f = vec![0u8; 64];
    put_u64(&mut f, 0, 1 + u64::from(seed));
    put_u64(&mut f, 8, 2 + u64::from(seed));
    put_u64(&mut f, 16, 3 + u64::from(seed));
    f[24..56].fill(0x10 + seed);
    f[56] = seed % 6;
    f
}

fn mk_aw(seed: u8) -> Vec<u8> {
    let mut a = vec![0u8; 32];
    put_u64(&mut a, 0, 10 + u64::from(seed));
    a[8..28].fill(0x20 + seed);
    a
}

fn mk_sig72(seed: u8) -> Vec<u8> {
    let mut s = vec![0u8; 72];
    s[0..32].fill(0x30 + seed);
    s[32..64].fill(0x40 + seed);
    s[64] = 27 + (seed % 2);
    s
}

struct Pool {
    next_id: u64,
    allocs: BTreeMap<u64, Vec<u8>>,
}

impl Pool {
    fn new() -> Self {
        Self {
            next_id: 10,
            allocs: BTreeMap::new(),
        }
    }

    fn alloc(&mut self, data: Vec<u8>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.allocs.insert(id, data);
        id
    }

    fn reserve(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn mk_str(&mut self, s: &[u8]) -> [u8; 24] {
        let mut out = [0u8; 24];
        if s.is_empty() {
            put_u64(&mut out, 8, 1);
            return out;
        }
        let id = self.alloc(s.to_vec());
        put_u64(&mut out, 0, s.len() as u64);
        put_u64(&mut out, 8, id);
        put_u64(&mut out, 16, s.len() as u64);
        out
    }

    fn put_empty_map(&self, use_tree: bool) -> [u8; 32] {
        let mut hdr = [0u8; 32];
        if use_tree {
            put_u64(&mut hdr, 0, NATIVE_MAP_TREE_TAG);
        } else {
            put_u64(&mut hdr, 8, 1);
        }
        hdr
    }

    fn put_map(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        stride: usize,
        val_off: usize,
        slots: Slots,
        use_tree: bool,
    ) -> [u8; 32] {
        if entries.is_empty() {
            return self.put_empty_map(use_tree);
        }
        let mut hdr = [0u8; 32];
        if !use_tree {
            let mut buf = Vec::with_capacity(entries.len() * stride);
            for (k, v) in entries {
                let mut row = vec![0u8; stride];
                if !k.is_empty() {
                    row[..k.len()].copy_from_slice(k);
                }
                if !v.is_empty() {
                    row[val_off..val_off + v.len()].copy_from_slice(v);
                }
                buf.extend_from_slice(&row);
            }
            let id = self.alloc(buf);
            put_u64(&mut hdr, 0, entries.len() as u64);
            put_u64(&mut hdr, 8, id);
            put_u64(&mut hdr, 16, 0);
            put_u64(&mut hdr, 24, entries.len() as u64);
            return hdr;
        }
        assert_eq!(entries.len(), 3);
        let (parent_off, key_off, v_off, v_w, len_off, edges_off) = slots;
        let pidx_off = len_off - 2;
        let leaf_sz = edges_off;
        let root_sz = edges_off + 12 * 8;
        let root_id = self.reserve();
        let l0_id = self.reserve();
        let l1_id = self.reserve();

        let make_node = |sz: usize,
                         parent: u64,
                         pidx: u16,
                         item: &(Vec<u8>, Vec<u8>),
                         edges: Option<[u64; 2]>| {
            let mut node = vec![0u8; sz];
            put_u64(&mut node, parent_off, parent);
            if !item.0.is_empty() {
                node[key_off..key_off + item.0.len()].copy_from_slice(&item.0);
            }
            assert_eq!(item.1.len(), v_w);
            if v_w > 0 {
                node[v_off..v_off + v_w].copy_from_slice(&item.1);
            }
            put_u16(&mut node, pidx_off, pidx);
            put_u16(&mut node, len_off, 1);
            if let Some(es) = edges {
                put_u64(&mut node, edges_off, es[0]);
                put_u64(&mut node, edges_off + 8, es[1]);
            }
            node
        };

        self.allocs
            .insert(l0_id, make_node(leaf_sz, root_id, 0, &entries[0], None));
        self.allocs
            .insert(l1_id, make_node(leaf_sz, root_id, 1, &entries[2], None));
        self.allocs.insert(
            root_id,
            make_node(root_sz, 0, 0, &entries[1], Some([l0_id, l1_id])),
        );
        put_u64(&mut hdr, 0, NATIVE_MAP_TREE_TAG);
        put_u64(&mut hdr, 8, root_id);
        put_u64(&mut hdr, 16, 1);
        put_u64(&mut hdr, 24, 3);
        hdr
    }
}

fn hex_digest(d: &[u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn slot_root_hex(report: &Node115RootReport, slot: usize) -> String {
    match report.slots().nth(slot).expect("slot in bounds").capture {
        Some(CaptureSlot::Value(node)) => {
            hex_digest(&compute_reduction_node_root(node).expect("slot root"))
        }
        other => panic!("slot {slot} missing: {other:?}"),
    }
}

fn base_sealed_image() -> Vec<u8> {
    let mut img = vec![0u8; 0x42c8];
    put_u64(&mut img, 0x28, 41);
    for offset in [0x1b40 + 0x300, 0x1ec8, 0x2278] {
        put_u32(&mut img, 0x1108 + offset, 2);
    }
    img
}

fn populate_slots_8_and_10(img: &mut [u8], pool: &mut Pool, use_tree: bool) -> (u64, u64) {
    // Slot 8: bridge2 at +0xba0 (488 B)
    let mut b8 = vec![0u8; 488];
    b8[24..48].copy_from_slice(&pool.mk_str(b"t1"));
    let mut t1_out = Vec::new();
    for i in 0..3u8 {
        let mut t1_in = Vec::new();
        for j in 0..3u8 {
            let hs: Vec<_> = (0..3u8)
                .map(|m| (vec![0x50 + i * 3 + j + m; 32], vec![]))
                .collect();
            let ads: Vec<_> = (0..3u8)
                .map(|m| (vec![0x60 + i * 3 + j + m; 20], vec![]))
                .collect();
            let mut iv = vec![0u8; 64];
            iv[0..32].copy_from_slice(&pool.put_map(&hs, 32, 32, SLOTS_B_HASHES, use_tree));
            iv[32..64].copy_from_slice(&pool.put_map(&ads, 20, 20, SLOTS_B_ADDRS, use_tree));
            t1_in.push((mk_aw(i * 10 + j), iv));
        }
        let mut v = vec![0u8; 72];
        put_u32(&mut v, 0, 0);
        v[8..40].copy_from_slice(&mk_aw(i));
        v[40..72].copy_from_slice(&pool.put_map(&t1_in, 96, 32, SLOTS_B_T123_IN, use_tree));
        t1_out.push((mk_five(i), v));
    }
    let t1_hdr = pool.put_map(&t1_out, 136, 64, SLOTS_B_T1_OUT, use_tree);
    b8[48..80].copy_from_slice(&t1_hdr);
    let s8_root_id = u64::from_le_bytes(t1_hdr[8..16].try_into().unwrap());

    b8[128..152].copy_from_slice(&pool.mk_str(b"t2"));
    let mut t2_out = Vec::new();
    for i in 0..3u8 {
        let mut t2_in = Vec::new();
        for j in 0..3u8 {
            let krs: Vec<_> = (0..3u8)
                .map(|m| (vec![0x70 + j + m; 32], mk_sig72(j + m)))
                .collect();
            let mut iv = vec![0u8; 64];
            iv[0..32].copy_from_slice(&pool.put_map(&krs, 104, 32, SLOTS_B_T23_OUT, use_tree));
            iv[32..64].copy_from_slice(&pool.put_empty_map(use_tree));
            t2_in.push((mk_aw(30 + i * 3 + j), iv));
        }
        let mut v = vec![0u8; 72];
        put_u32(&mut v, 0, 1);
        v[40..72].copy_from_slice(&pool.put_map(&t2_in, 96, 32, SLOTS_B_T123_IN, use_tree));
        t2_out.push((mk_aw(40 + i), v));
    }
    b8[152..184].copy_from_slice(&pool.put_map(&t2_out, 104, 32, SLOTS_B_T23_OUT, use_tree));

    b8[184..208].copy_from_slice(&pool.mk_str(b"t3"));
    let mut t3_out = Vec::new();
    for i in 0..3u8 {
        let mut t3_in = Vec::new();
        for j in 0..3u8 {
            let hs: Vec<_> = (0..3u8)
                .map(|m| (vec![0x80 + i * 3 + j + m; 32], vec![]))
                .collect();
            let mut iv = vec![0u8; 64];
            iv[0..32].copy_from_slice(&pool.put_map(&hs, 32, 32, SLOTS_B_HASHES, use_tree));
            iv[32..64].copy_from_slice(&pool.put_empty_map(use_tree));
            t3_in.push((vec![0x90 + i * 3 + j; 32], iv));
        }
        let mut v = vec![0u8; 72];
        v[0..32].copy_from_slice(&pool.put_map(&t3_in, 96, 32, SLOTS_B_T123_IN, use_tree));
        v[32] = 0;
        v[33..65].fill(0xa0 + i);
        t3_out.push((mk_aw(50 + i), v));
    }
    b8[208..240].copy_from_slice(&pool.put_map(&t3_out, 104, 32, SLOTS_B_T23_OUT, use_tree));

    b8[240..264].copy_from_slice(&pool.mk_str(b"t4"));
    let mut t4_out = Vec::new();
    for i in 0..3u8 {
        let mut t4_in = Vec::new();
        for j in 0..3u8 {
            let krs: Vec<_> = (0..3u8)
                .map(|m| (vec![0xb0 + j + m; 32], mk_sig72(20 + j + m)))
                .collect();
            let mut iv = vec![0u8; 64];
            iv[0..32].copy_from_slice(&pool.put_map(&krs, 104, 32, SLOTS_B_T23_OUT, use_tree));
            iv[32..64].copy_from_slice(&pool.put_empty_map(use_tree));
            t4_in.push((vec![], iv));
        }
        let mut v = vec![0u8; 40];
        v[0..32].copy_from_slice(&pool.put_map(&t4_in, 64, 0, SLOTS_B_T45_IN, use_tree));
        v[32] = 0;
        t4_out.push(((100u64 + u64::from(i)).to_le_bytes().to_vec(), v));
    }
    b8[264..296].copy_from_slice(&pool.put_map(&t4_out, 48, 8, SLOTS_B_T45_OUT, use_tree));

    b8[296..320].copy_from_slice(&pool.mk_str(b"t5"));
    let mut t5_out = Vec::new();
    for i in 0..3u8 {
        let mut t5_in = Vec::new();
        for j in 0..3u8 {
            let hs: Vec<_> = (0..3u8)
                .map(|m| (vec![0xc0 + i * 3 + j + m; 32], vec![]))
                .collect();
            let mut iv = vec![0u8; 64];
            iv[0..32].copy_from_slice(&pool.put_map(&hs, 32, 32, SLOTS_B_HASHES, use_tree));
            iv[32..64].copy_from_slice(&pool.put_empty_map(use_tree));
            t5_in.push((vec![], iv));
        }
        let mut v = vec![0u8; 40];
        v[0..32].copy_from_slice(&pool.put_map(&t5_in, 64, 0, SLOTS_B_T45_IN, use_tree));
        v[32] = 1;
        t5_out.push(((200u64 + u64::from(i)).to_le_bytes().to_vec(), v));
    }
    b8[320..352].copy_from_slice(&pool.put_map(&t5_out, 48, 8, SLOTS_B_T45_OUT, use_tree));

    let mut ents = Vec::new();
    for i in 0..3u8 {
        let mut v = vec![0u8; 40];
        put_u64(&mut v, 0, 300 + u64::from(i));
        v[8..20].copy_from_slice(&mk_time(2025, 1 + i32::from(i), 10 + u32::from(i), 1));
        v[20..40].fill(0xd0 + i);
        ents.push((mk_five(10 + i), v));
    }
    b8[352..384].copy_from_slice(&pool.put_map(&ents, 104, 64, SLOTS_B_ENTRIES, use_tree));

    let mut accts = Vec::new();
    for i in 0..3u8 {
        let mut v = vec![0u8; 32];
        put_u64(&mut v, 0, 400 + u64::from(i));
        put_u64(&mut v, 8, 500 + u64::from(i));
        if i != 1 {
            v[16..28].copy_from_slice(&mk_time(2025, 2 + i32::from(i), 20 + u32::from(i), 2));
        }
        accts.push((vec![0xe0 + i; 20], v));
    }
    b8[384..416].copy_from_slice(&pool.put_map(&accts, 56, 24, SLOTS_B_ACCTS, use_tree));

    let tms: Vec<_> = (0..3u8)
        .map(|i| {
            (
                mk_aw(60 + i),
                mk_time(2025, 3 + i32::from(i), 30 + u32::from(i), 3).to_vec(),
            )
        })
        .collect();
    b8[416..448].copy_from_slice(&pool.put_map(&tms, 48, 32, SLOTS_B_TIMES, use_tree));
    img[0xba0..0xd88].copy_from_slice(&b8);

    // Slot 10: c_staking at +0xd88 (0x360 = 864 B)
    let mut b10 = vec![0u8; 0x360];
    let c_amts: Vec<_> = (0..3u8)
        .map(|i| {
            let mut v = vec![0u8; 16];
            put_u64(&mut v, 0, 10 + u64::from(i));
            put_u64(&mut v, 8, 20 + u64::from(i));
            (vec![0x10 + i; 20], v)
        })
        .collect();
    let camts_hdr = pool.put_map(&c_amts, 40, 24, SLOTS_CS_MSC1, use_tree);
    b10[16..48].copy_from_slice(&camts_hdr);

    let mut fh = Vec::new();
    for i in 0..3u8 {
        let mut cur = vec![0u8; 72];
        put_u32(&mut cur, 0, 1);
        put_u64(&mut cur, 8, 100 + u64::from(i));
        let sub: Vec<_> = (0..3u8)
            .map(|j| {
                let mut v = vec![0u8; 16];
                put_u64(&mut v, 0, 30 + u64::from(j));
                put_u64(&mut v, 8, 40 + u64::from(j));
                (vec![0x15 + i * 3 + j; 20], v)
            })
            .collect();
        cur[16..48].copy_from_slice(&pool.put_map(&sub, 40, 24, SLOTS_CS_MSC1, use_tree));
        fh.push(((1u64 + u64::from(i)).to_le_bytes().to_vec(), cur));
    }
    b10[72..104].copy_from_slice(&pool.put_map(&fh, 80, 8, SLOTS_CS_HIST1, use_tree));

    b10[152..176].copy_from_slice(&pool.mk_str(b"cs"));
    let mut tr_ents = Vec::new();
    for i in 0..3u8 {
        let mut inners = Vec::new();
        for j in 0..3u8 {
            let atms: Vec<_> = (0..3u8)
                .map(|m| {
                    (
                        vec![0x20 + j + m; 20],
                        mk_time(2025, 1 + i32::from(m), 5 + u32::from(j), 1).to_vec(),
                    )
                })
                .collect();
            let mut iv = vec![0u8; 64];
            iv[0..32].copy_from_slice(&pool.put_map(&atms, 32, 20, SLOTS_CS_ATIMES, use_tree));
            iv[32..64].copy_from_slice(&pool.put_empty_map(use_tree));
            inners.push((vec![], iv));
        }
        let mut v = vec![0u8; 40];
        v[0..32].copy_from_slice(&pool.put_map(&inners, 64, 0, SLOTS_B_T45_IN, use_tree));
        v[32] = i % 2;
        tr_ents.push((vec![0x25 + i; 20], v));
    }
    b10[176..208].copy_from_slice(&pool.put_map(&tr_ents, 64, 24, SLOTS_CS_ADDR40, use_tree));

    let mut recs = Vec::new();
    for i in 0..3u8 {
        let mut v = vec![0u8; 88];
        v[0..24].copy_from_slice(&pool.mk_str(format!("r{i}").as_bytes()));
        v[24..48].copy_from_slice(&pool.mk_str(format!("d{i}").as_bytes()));
        put_u64(&mut v, 48, 50 + u64::from(i));
        put_u32(&mut v, 56, 60 + u32::from(i));
        v[60..80].fill(0x30 + i);
        v[80] = i % 2;
        recs.push((vec![0x35 + i; 20], v));
    }
    b10[208..240].copy_from_slice(&pool.put_map(&recs, 112, 24, SLOTS_CS_RECS, use_tree));

    let mut bf = Vec::new();
    for i in 0..3u8 {
        let mut ins = Vec::new();
        for j in 0..3u8 {
            let mut iv = vec![0u8; 24];
            put_u64(&mut iv, 0, 70 + u64::from(j));
            iv[8..20].copy_from_slice(&mk_time(2025, 3 + i32::from(j), 7 + u32::from(i), 3));
            ins.push((vec![0x40 + i * 3 + j; 20], iv));
        }
        bf.push((
            vec![0x45 + i; 20],
            pool.put_map(&ins, 48, 24, SLOTS_CS_ADDR24, use_tree)
                .to_vec(),
        ));
    }
    b10[240..272].copy_from_slice(&pool.put_map(&bf, 56, 24, SLOTS_CS_ADDR32, use_tree));

    let mut bs = Vec::new();
    for i in 0..3u8 {
        let ins: Vec<_> = (0..3u8)
            .map(|j| {
                let mut iv = vec![0u8; 24];
                put_u64(&mut iv, 0, 80 + u64::from(j));
                put_u64(&mut iv, 8, 90 + u64::from(j));
                put_u64(&mut iv, 16, 100 + u64::from(j));
                (vec![0x50 + i * 3 + j; 20], iv)
            })
            .collect();
        let mut v = vec![0u8; 40];
        v[0..32].copy_from_slice(&pool.put_map(&ins, 48, 24, SLOTS_CS_ADDR24, use_tree));
        put_u64(&mut v, 32, 110 + u64::from(i));
        bs.push((vec![0x55 + i; 20], v));
    }
    b10[272..304].copy_from_slice(&pool.put_map(&bs, 64, 24, SLOTS_CS_ADDR40, use_tree));

    let mut hs = Vec::new();
    for i in 0..3u8 {
        let ins: Vec<_> = (0..3u8)
            .map(|j| {
                let mut iv = vec![0u8; 16];
                put_u64(&mut iv, 0, 120 + u64::from(j));
                iv[8] = j % 3;
                (vec![0x60 + i * 3 + j; 20], iv)
            })
            .collect();
        let mut v = vec![0u8; 128];
        v[0..24].copy_from_slice(&pool.mk_str(format!("h{i}").as_bytes()));
        v[24..48].copy_from_slice(&pool.mk_str(format!("u{i}").as_bytes()));
        v[48..80].copy_from_slice(&pool.put_map(&ins, 40, 24, SLOTS_CS_MSC1, use_tree));
        put_u64(&mut v, 80, 130 + u64::from(i));
        v[88..100].copy_from_slice(&mk_time(2025, 4 + i32::from(i), 8 + u32::from(i), 4));
        v[100..120].fill(0x65 + i);
        v[120] = i % 4;
        hs.push((vec![0x6a + i; 32], v));
    }
    let hs_hdr = pool.put_map(&hs, 160, 32, SLOTS_CS_HASHES, use_tree);
    b10[304..336].copy_from_slice(&hs_hdr);
    let s10_root_id = u64::from_le_bytes(hs_hdr[8..16].try_into().unwrap());

    let sh: Vec<_> = (0..3u8)
        .map(|i| {
            (
                (200u64 + u64::from(i)).to_le_bytes().to_vec(),
                vec![0u8; 24],
            )
        })
        .collect();
    b10[336..368].copy_from_slice(&pool.put_map(&sh, 32, 8, SLOTS_CS_HIST2, use_tree));

    let at1: Vec<_> = (0..3u8)
        .map(|i| {
            (
                vec![0x70 + i; 20],
                mk_time(2025, 5 + i32::from(i), 9, 5).to_vec(),
            )
        })
        .collect();
    let at2: Vec<_> = (0..3u8)
        .map(|i| {
            (
                vec![0x75 + i; 20],
                mk_time(2025, 6 + i32::from(i), 10, 6).to_vec(),
            )
        })
        .collect();
    b10[424..456].copy_from_slice(&pool.put_map(&at1, 32, 20, SLOTS_CS_ATIMES, use_tree));
    b10[456..488].copy_from_slice(&pool.put_map(&at2, 32, 20, SLOTS_CS_ATIMES, use_tree));

    let trf: Vec<_> = (0..3u8)
        .map(|i| {
            let mut v = vec![0u8; 32];
            put_u64(&mut v, 0, 140 + u64::from(i));
            v[8..28].fill(0x80 + i);
            (vec![0x85 + i; 20], v)
        })
        .collect();
    b10[488..520].copy_from_slice(&pool.put_map(&trf, 56, 24, SLOTS_CS_ADDR32, use_tree));

    let amts: Vec<_> = (0..3u8)
        .map(|i| {
            (
                vec![0x90 + i; 20],
                (150u64 + u64::from(i)).to_le_bytes().to_vec(),
            )
        })
        .collect();
    b10[520..552].copy_from_slice(&pool.put_map(&amts, 32, 24, SLOTS_CS_BALS, use_tree));

    let dtd: Vec<_> = (0..3u8)
        .map(|i| {
            let mut v = vec![0u8; 24];
            put_u64(&mut v, 0, 160 + u64::from(i));
            if i != 1 {
                v[8..20].copy_from_slice(&mk_time(2025, 7 + i32::from(i), 11, 7));
            }
            (vec![0x95 + i; 20], v)
        })
        .collect();
    b10[552..584].copy_from_slice(&pool.put_map(&dtd, 48, 24, SLOTS_CS_ADDR24, use_tree));

    let mut bt1 = Vec::new();
    for i in 0..3u8 {
        let mut el = vec![0u8; 32];
        put_u64(&mut el, 0, 170 + u64::from(i));
        el[8..28].fill(0xa0 + i);
        let vp = pool.alloc(el);
        let mut vh = vec![0u8; 24];
        put_u64(&mut vh, 0, 1);
        put_u64(&mut vh, 8, vp);
        put_u64(&mut vh, 16, 1);
        bt1.push((mk_time(2025, 8 + i32::from(i), 12, 8).to_vec(), vh));
    }
    b10[584..616].copy_from_slice(&pool.put_map(&bt1, 40, 16, SLOTS_CS_SCHED, use_tree));

    let bt2: Vec<_> = (0..3u8)
        .map(|i| {
            let mut v = vec![0u8; 16];
            put_u64(&mut v, 0, 180 + u64::from(i));
            put_u64(&mut v, 8, 190 + u64::from(i));
            (vec![0xa5 + i; 20], v)
        })
        .collect();
    b10[616..648].copy_from_slice(&pool.put_map(&bt2, 40, 24, SLOTS_CS_MSC1, use_tree));

    let evs: Vec<_> = (0..3u8)
        .map(|i| {
            let mut v = vec![0u8; 28];
            v[0..12].copy_from_slice(&mk_time(2025, 9 + i32::from(i), 13, 9));
            v[12..24].copy_from_slice(&mk_time(2025, 10 + i32::from(i), 14, 10));
            v[24] = i % 2;
            (vec![0xb0 + i; 20], v)
        })
        .collect();
    b10[648..680].copy_from_slice(&pool.put_map(&evs, 48, 20, SLOTS_CS_EVENTS, use_tree));
    b10[848..860].copy_from_slice(&mk_time(2025, 11, 15, 11));
    img[0xd88..0x10e8].copy_from_slice(&b10);

    (s8_root_id, s10_root_id)
}

#[test]
fn tree_and_ring_maps_match_pinned_node115_roots_for_slots_8_and_10() {
    let mut img_ring = base_sealed_image();
    let mut pool_ring = Pool::new();
    populate_slots_8_and_10(&mut img_ring, &mut pool_ring, false);
    let refs_ring: BTreeMap<u64, &[u8]> = pool_ring
        .allocs
        .iter()
        .map(|(&k, v)| (k, v.as_slice()))
        .collect();
    let rep_ring =
        Node115RootReport::from_compact_exchange_with_allocations(&img_ring, 41, &refs_ring)
            .expect("ring report");

    let mut img_tree = base_sealed_image();
    let mut pool_tree = Pool::new();
    populate_slots_8_and_10(&mut img_tree, &mut pool_tree, true);
    let refs_tree: BTreeMap<u64, &[u8]> = pool_tree
        .allocs
        .iter()
        .map(|(&k, v)| (k, v.as_slice()))
        .collect();
    let rep_tree =
        Node115RootReport::from_compact_exchange_with_allocations(&img_tree, 41, &refs_tree)
            .expect("tree report");

    assert_eq!(rep_ring.missing_slots().count(), 0);
    assert_eq!(rep_tree.missing_slots().count(), 0);
    assert_eq!(slot_root_hex(&rep_ring, 8), PINNED_SLOT8_ROOT);
    assert_eq!(slot_root_hex(&rep_tree, 8), PINNED_SLOT8_ROOT);
    assert_eq!(slot_root_hex(&rep_ring, 10), PINNED_SLOT10_ROOT);
    assert_eq!(slot_root_hex(&rep_tree, 10), PINNED_SLOT10_ROOT);
    assert_eq!(
        rep_ring.compute_state_root().unwrap(),
        rep_tree.compute_state_root().unwrap()
    );
}

#[test]
fn tree_map_negative_controls_isolate_slots_8_and_10() {
    let mut img = base_sealed_image();
    let mut pool = Pool::new();
    let (s8_id, s10_id) = populate_slots_8_and_10(&mut img, &mut pool, true);

    let assert_only_missing = |allocs: &BTreeMap<u64, Vec<u8>>, slot: usize, label: &str| {
        let refs: BTreeMap<u64, &[u8]> = allocs.iter().map(|(&k, v)| (k, v.as_slice())).collect();
        let rep = Node115RootReport::from_compact_exchange_with_allocations(&img, 41, &refs)
            .expect("report");
        let missing: Vec<_> = rep.missing_slots().map(|s| s.index).collect();
        assert_eq!(missing, vec![slot], "control {label}");
        assert!(rep.compute_state_root().is_err(), "control {label}");
    };

    // 1. Missing roots isolate each slot
    let mut bad = pool.allocs.clone();
    bad.remove(&s8_id);
    assert_only_missing(&bad, 8, "slot8 missing tracker1 root");

    let mut bad = pool.allocs.clone();
    bad.remove(&s10_id);
    assert_only_missing(&bad, 10, "slot10 missing hashes root");

    // 2. Corrupt parent backlink in Slot 8 tracker1 leaf
    let mut bad = pool.allocs.clone();
    let l0_id = u64::from_le_bytes(bad[&s8_id][0x5e8..0x5f0].try_into().unwrap());
    put_u64(bad.get_mut(&l0_id).unwrap(), 0x2c0, 999_999);
    assert_only_missing(&bad, 8, "slot8 corrupt parent backlink");

    // 3. Duplicate key across nodes in Slot 10 hashes tree
    let mut bad = pool.allocs.clone();
    let l1_id = u64::from_le_bytes(bad[&s10_id][0x6f0 + 8..0x6f0 + 16].try_into().unwrap());
    let dup = bad[&s10_id][0x580..0x580 + 32].to_vec();
    bad.get_mut(&l1_id).unwrap()[0x580..0x580 + 32].copy_from_slice(&dup);
    assert_only_missing(&bad, 10, "slot10 duplicate hash key");

    // 4. Corrupt parent_idx in Slot 10 hashes right leaf
    let mut bad = pool.allocs.clone();
    put_u16(bad.get_mut(&l1_id).unwrap(), 0x6e8, 0);
    assert_only_missing(&bad, 10, "slot10 corrupt parent_idx");
}
