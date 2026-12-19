//! Locus child 8 `blp` at Locus +0x670: descriptor 0x6479498 (336 bytes),
//! visitor 0x37146b0, packet RE-009-i11359-compact-locus-blp. The visitor
//! requires a 22-child node and visits each child once. Nested values are
//! two-, three- and four-lane groups (0x41ae280, 0x41adc70, 0x41ad9a0),
//! one indexed table (0x46a4150) and three ring-or-tree maps (0x3c50680,
//! 0x3c5bab0, 0x3c68900). Every row of a table or map writes into the same
//! destinations, so each leaf is one stream in visit order.
use super::{Stream, ring_maps};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use std::collections::{BTreeMap, BTreeSet};

/// Offset of `blp` from the Locus base (captures.tsv row 0.8).
pub(super) const BLP: usize = 0x670;
/// Descriptor 0x6479498 size.
pub(super) const BLP_LEN: usize = 0x150;

/// 0x37146b0 children that write one stored byte (0x6465390, 0x1419d40).
const BYTES: [(u64, usize); 5] = [(0, 0x148), (1, 0x149), (2, 0x14a), (3, 0x14b), (6, 0x14c)];
/// Child 19, the sixth byte.
const LAST_BYTE: (u64, usize) = (19, 0x14d);
/// Children that write the eight stored bytes: qwords (0x64652c8,
/// 0x6468f98) and binary64 values (0x64679d8, 0x1419900).
const WORDS: [(u64, usize); 5] = [(4, 0x110), (5, 0x118), (7, 0x120), (10, 0x130), (11, 0x138)];
/// Qword and empty unit leaf: 0x47126a0 (child 8), 0x46f5490 (child 20).
const UNITS: [(u64, usize); 2] = [(8, 0x128), (20, 0x140)];
/// Qword pairs, field +8 first: 0x46f4560 (child 13), 0x4306170 (14, 15,
/// 17, 18).
const PAIRS: [(u64, usize); 5] = [(13, 0xa8), (14, 0xb8), (15, 0xc8), (17, 0xd8), (18, 0xe8)];
/// Child 16 (0x4306a30): qword, then clock at +8.
const STAMP: (u64, usize) = (16, 0xf8);
/// Child 9 (0x37162e0, 48 bytes): byte +0x28, qword +0x20, map +0.
const POOLS: (u64, usize) = (9, 0x58);
/// Child 12 (0x37bb420, 88 bytes): option +0, table +0x10.
const LEDGER: (u64, usize) = (12, 0);
/// Child 21 (0x3c5bab0): Address map.
const USERS: (u64, usize) = (21, 0x88);

/// Map strides: Address rows 0x50 (value +0x18), qword rows 0xb8 and 0x28
/// (value +8). Table rows 0x30: value +0, qword key +0x28.
const USER_ROW: usize = 0x50;
const POOL_ROW: usize = 0xb8;
const SLOT_ROW: usize = 0x28;
const TABLE_ROW: usize = 0x30;
const TABLE_KEY: usize = 0x28;
/// Table words read by 0x46a4150: rows +8, length +0x10, count +0x30.
const ROWS: usize = 0x8;
const LEN: usize = 0x10;
const COUNT: usize = 0x30;

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn at(path: &[u64], index: u64) -> Vec<u64> {
    let mut p = path.to_vec();
    p.push(index);
    p
}

/// Leaf streams by raw path below `blp`. A leaf exists once visited, even
/// when nothing is written (a zero-sized field); a branch exists once one
/// of its leaves does.
#[derive(Default)]
struct Sink(BTreeMap<Vec<u64>, Stream>);

impl Sink {
    fn put(&mut self, path: &[u64], bytes: &[u8]) {
        self.0
            .entry(path.to_vec())
            .or_insert_with(Stream::new)
            .append(bytes);
    }

    /// Qword writers 0x14199b0, 0x141b3c0 and binary64 writer 0x1419900
    /// all append the eight stored bytes.
    fn qword(&mut self, path: &[u64], b: &[u8], off: usize) {
        self.put(path, &b[off..off + 8]);
    }

    /// 0x3d5e950 (descriptors 0x6482708, 0x64679b0).
    fn clock(&mut self, path: &[u64], b: &[u8], off: usize) {
        self.0
            .entry(path.to_vec())
            .or_insert_with(Stream::new)
            .time(&b[off..off + 12]);
    }

    /// Qword in child 0 and a zero-sized field in child 1, whose visitor
    /// writes nothing: 0x47126a0, 0x46f5490, 0x43c6a50, 0x37140a0, 0x3f7a8b0.
    fn unit(&mut self, path: &[u64], b: &[u8], off: usize) {
        self.qword(&at(path, 0), b, off);
        self.put(&at(path, 1), &[]);
    }

    /// 0x46f4560 and 0x4306170: child 0 the qword at +8, child 1 at +0.
    fn pair(&mut self, path: &[u64], b: &[u8], off: usize) {
        self.qword(&at(path, 0), b, off + 8);
        self.qword(&at(path, 1), b, off);
    }

    /// 0x4514270: a zero qword is None. Some passes the qword to 0x3f7a8b0
    /// in child 0; both arms write the tag (static tuples 0x648e5d8 = 1,
    /// 0x648e5e8 = 0) in child 1.
    fn nonzero(&mut self, path: &[u64], b: &[u8], off: usize) {
        let some = word(b, off) != 0;
        if some {
            self.unit(&at(path, 0), b, off);
        }
        self.put(&at(path, 1), &u64::from(some).to_le_bytes());
    }

    /// 0x4514d70, 0x45148f0, 0x4513bf0: only the low dword of the tag at +0
    /// is tested; 1 is Some with the payload at +8 in child 0. Both arms
    /// write the tag in child 1. Local admission, not a claim about the
    /// native visitors: the low dword is 0 or 1.
    fn option(
        &mut self,
        path: &[u64],
        b: &[u8],
        off: usize,
        payload: impl FnOnce(&mut Self, &[u64]),
    ) -> Option<()> {
        let some = match u32::from_le_bytes(b[off..off + 4].try_into().unwrap()) {
            0 => false,
            1 => true,
            _ => return None,
        };
        if some {
            payload(self, &at(path, 0));
        }
        self.put(&at(path, 1), &u64::from(some).to_le_bytes());
        Some(())
    }

    fn finish(self) -> ReductionNode {
        let leaves: Vec<_> = self
            .0
            .into_iter()
            .filter_map(|(path, stream)| Some((path, stream.finish()?)))
            .collect();
        branch(&leaves, 0)
    }
}

/// Rows whose paths share a prefix of length `depth`, grouped by the next
/// index; a path that ends there is a leaf.
fn branch(leaves: &[(Vec<u64>, ReductionNode)], depth: usize) -> ReductionNode {
    let mut rows = Vec::new();
    let mut start = 0;
    while start < leaves.len() {
        let index = leaves[start].0[depth];
        let end = start + leaves[start..].partition_point(|(p, _)| p[depth] == index);
        let group = &leaves[start..end];
        let value = if group.len() == 1 && group[0].0.len() == depth + 1 {
            group[0].1.clone()
        } else {
            branch(group, depth + 1)
        };
        rows.push(ReductionRow { index, value });
        start = end;
    }
    ReductionNode::Nested(rows)
}

/// 0x4305c20 (32 bytes) and 0x4305ba0 (64 bytes): a two-element array
/// whose elements both go to child 0, then the stack constant 2 as a qword
/// (0x64652c8) in child 1.
fn pair_array(
    sink: &mut Sink,
    path: &[u64],
    width: usize,
    element: impl Fn(&mut Sink, &[u64], usize),
) {
    for i in 0..2 {
        element(sink, &at(path, 0), i * width);
    }
    sink.put(&at(path, 1), &2u64.to_le_bytes());
}

/// 0x3715cd0: the 176-byte value of the map at blp +0x58, ten children.
fn pool(sink: &mut Sink, path: &[u64], v: &[u8]) -> Option<()> {
    let p = |i| at(path, i);
    sink.clock(&p(0), v, 0xa0);
    sink.unit(&p(1), v, 0x18); // 0x64653b8 -> 0x43c6a50
    sink.unit(&p(2), v, 0x20);
    sink.unit(&p(3), v, 0x28);
    sink.nonzero(&p(4), v, 0x30); // 0x64653e0 -> 0x4514270
    sink.nonzero(&p(5), v, 0x38);
    // 0x6469fa8 -> 0x4305ba0: two 32-byte 0x37b9500 records at +0x40.
    pair_array(sink, &p(6), 0x20, |s, q, o| {
        let o = 0x40 + o;
        s.unit(&at(q, 0), v, o); // 0x646a330 -> 0x37140a0
        s.unit(&at(q, 1), v, o + 8); // 0x64653b8 -> 0x43c6a50
        s.unit(&at(q, 2), v, o + 0x10);
        s.qword(&at(q, 3), v, o + 0x18); // 0x646a358 -> 0x3716960
    });
    // 0x6469fd0 -> 0x44e9e90: four qwords (0x648d150).
    for i in 0..4 {
        sink.qword(&at(&p(7), i), v, 0x80 + 8 * i as usize);
    }
    sink.unit(&p(8), v, 0x10); // 0x6469ff8 -> 0x3f7a8b0
    // 0x646a020 -> 0x45148f0: payload qword leaf (0x648ed50).
    sink.option(&p(9), v, 0, |s, q| s.qword(q, v, 8))
}

/// 0x37169c0: the 56-byte value of the Address map at blp +0x88. Child 0
/// is 0x4306a30 at +0x20 (qword, clock); child 1 the qword map at +0,
/// shared by every user: keys, 32-byte values (0x4305c20), per-user count.
fn user(sink: &mut Sink, path: &[u64], v: &[u8], allocations: &BTreeMap<u64, &[u8]>) -> Option<()> {
    sink.qword(&at(&at(path, 0), 0), v, 0x20);
    sink.clock(&at(&at(path, 0), 1), v, 0x28);
    let slots = at(path, 1);
    ring_maps::word_entries(&v[..32], SLOT_ROW, allocations, |key, value| {
        sink.put(&at(&slots, 0), key);
        // Two 16-byte 0x37ba1f0 records: (0x43c6a50, 0x37140a0).
        pair_array(sink, &at(&slots, 1), 0x10, |s, q, o| {
            s.unit(&at(q, 0), value, o);
            s.unit(&at(q, 1), value, o + 8);
        });
        Some(())
    })?;
    sink.put(&at(&slots, 2), &v[24..32]);
    Some(())
}

/// 0x46a4150: the uac-family table at blp +0x10. Local admission: a
/// nonempty table needs its row buffer and distinct keys.
fn table(
    sink: &mut Sink,
    path: &[u64],
    field: &[u8],
    allocations: &BTreeMap<u64, &[u8]>,
) -> Option<()> {
    let len = usize::try_from(word(field, LEN)).ok()?;
    if len != 0 {
        let id = word(field, ROWS);
        if id == 0 {
            return None;
        }
        let rows = allocations.get(&id)?.get(..len.checked_mul(TABLE_ROW)?)?;
        let mut seen = BTreeSet::new();
        for row in rows.chunks_exact(TABLE_ROW) {
            let key = &row[TABLE_KEY..TABLE_KEY + 8];
            if !seen.insert(key) {
                return None;
            }
            sink.put(&at(path, 0), key);
            // 0x35c40d0: +0x10, +0x18 (0x4514270), +0 (0x4513bf0).
            let value = at(path, 1);
            sink.nonzero(&at(&value, 0), row, 0x10);
            sink.nonzero(&at(&value, 1), row, 0x18);
            sink.option(&at(&value, 2), row, 0, |s, q| s.unit(q, row, 8))?;
        }
    }
    sink.put(&at(path, 2), &field[COUNT..COUNT + 8]);
    Some(())
}

/// The `blp` child. `None` when a map, the table or an option tag is not
/// consistent (local admission).
pub(super) fn subtree(b: &[u8], allocations: &BTreeMap<u64, &[u8]>) -> Option<ReductionNode> {
    let mut sink = Sink::default();
    for (i, off) in BYTES.into_iter().chain([LAST_BYTE]) {
        sink.put(&[i], &b[off..off + 1]);
    }
    for (i, off) in WORDS {
        sink.qword(&[i], b, off);
    }
    for (i, off) in UNITS {
        sink.unit(&[i], b, off);
    }
    for (i, off) in PAIRS {
        sink.pair(&[i], b, off);
    }
    sink.qword(&[STAMP.0, 0], b, STAMP.1);
    sink.clock(&[STAMP.0, 1], b, STAMP.1 + 8);

    let (i, off) = POOLS;
    sink.put(&[i, 0], &b[off + 0x28..off + 0x29]);
    sink.qword(&[i, 1], b, off + 0x20);
    let map = &b[off..off + 32];
    ring_maps::word_entries(map, POOL_ROW, allocations, |key, value| {
        sink.put(&[i, 2, 0], key);
        pool(&mut sink, &[i, 2, 1], value)
    })?;
    sink.put(&[i, 2, 2], &map[24..32]);

    let (i, off) = LEDGER;
    // 0x646a768 -> 0x4514d70: payload binary64 leaf (0x648ee90).
    sink.option(&[i, 0], b, off, |s, q| s.qword(q, b, off + 8))?;
    table(&mut sink, &[i, 1], &b[off + 0x10..off + 0x58], allocations)?;

    let (i, off) = USERS;
    let map = &b[off..off + 32];
    ring_maps::entries(map, USER_ROW, allocations, |key, value| {
        sink.put(&[i, 0], key);
        user(&mut sink, &[i, 1], value, allocations)
    })?;
    sink.put(&[i, 2], &map[24..32]);
    Some(sink.finish())
}
