//! Locus child 3 `ftr` at Locus +0x7d8: descriptor 0x64793f8 (400 bytes),
//! visitor 0x3d24e80, packet RE-009-i11359-compact-locus-ftr. The visitor
//! requires a 10-child node and visits each child once. Nested values are
//! groups of two to eight lanes (0x41ae280, 0x41adc70, 0x41ad9a0,
//! 0x41ad070, 0x41ade90, 0x41ae850), three vectors, one Address set, one
//! indexed table (0x46a1ac0) and eight ring-or-tree maps. Every row of a
//! table, vector or map writes into the same destinations, so each leaf is
//! one stream in visit order.
use super::{Stream, address_sets, ring_maps};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use std::collections::{BTreeMap, BTreeSet};

/// Offset of `ftr` from the Locus base (captures.tsv row 0.3).
pub(super) const FTR: usize = 0x7d8;
/// Descriptor 0x64793f8 size.
pub(super) const FTR_LEN: usize = 0x190;

/// 0x3d24e80 children with their field offsets.
const BOOK: (u64, usize) = (0, 0); // 0x37163e0, 176 bytes
const SET: (u64, usize) = (1, 0x158); // 0x4511e20, Address set
const TABLE: (u64, usize) = (2, 0xb0); // 0x46a1ac0, 72 bytes
const NAMED: (u64, usize) = (3, 0xf8); // 0x3c61c30
const ALIASES: (u64, usize) = (4, 0x118); // 0x3c58da0
const WORD: (u64, usize) = (5, 0x170); // 0x14199b0
const UNITS: [(u64, usize); 2] = [(6, 0x178), (7, 0x180)]; // 0x47126a0, 0x46f5490
const NESTED: (u64, usize) = (8, 0x138); // 0x3d2b090 -> 0x3c59160
const BYTE: (u64, usize) = (9, 0x188); // 0x1419d40

/// A ring-or-tree map: ring stride, key width, ring value offset and the
/// tree node slots (parent, keys, values, value width, length, edges) read
/// by its iterator.
pub(super) struct Map {
    pub(super) stride: usize,
    pub(super) key: usize,
    pub(super) offset: usize,
    pub(super) slots: (usize, usize, usize, usize, usize, usize),
}

/// 0x3c62ef0 (book +0x48): Address -> binary64, iterator 0x37c7260.
const PRICES: Map = Map { stride: 0x20, key: 20, offset: 0x18, slots: (0, 0x60, 8, 8, 0x13e, 0x140) };
/// 0x3c55190 (table value +0x80): Address -> qword, iterator 0x37c4430.
const SHARES: Map = Map { stride: 0x20, key: 20, offset: 0x18, slots: (0, 0x60, 8, 8, 0x13e, 0x140) };
/// 0x3c66730 (table value +0xa0): qword -> 48 bytes, iterator 0x37c6220.
const EPOCHS: Map = Map { stride: 0x38, key: 8, offset: 8, slots: (0x210, 0x218, 0, 0x30, 0x272, 0x278) };
/// 0x3c61c30 (ftr +0xf8): Address -> 80 bytes, iterator 0x37c4200.
const NAMED_MAP: Map = Map { stride: 0x68, key: 20, offset: 0x18, slots: (0x370, 0x378, 0, 0x50, 0x456, 0x458) };
/// 0x3c4d970 (named value +0x18): Address -> clock, iterator 0x37c6000.
const STAMPS: Map = Map { stride: 0x20, key: 20, offset: 0x14, slots: (0, 8, 0xe4, 12, 0x16a, 0x170) };
/// 0x3c58da0 (ftr +0x118): String -> Address, iterator 0x37ca8e0.
const ALIAS_MAP: Map = Map { stride: 0x30, key: 24, offset: 0x18, slots: (0, 8, 0x110, 20, 0x1ee, 0x1f0) };
/// 0x3c59160 (ftr +0x138): Address -> 32-byte map, iterator 0x37c3db0.
const OUTER: Map = Map { stride: 0x38, key: 20, offset: 0x18, slots: (0x160, 0x168, 0, 32, 0x246, 0x248) };
/// 0x3c6a340 (outer value): qword -> qword and unit, iterator 0x37c3750.
const INNER: Map = Map { stride: 0x10, key: 8, offset: 8, slots: (0, 8, 0x60, 8, 0xba, 0xc0) };

/// Table words read by 0x46a1ac0: rows +8, length +0x10, count +0x30.
/// Rows are 0x100 bytes: the 224-byte record at +0, the Address at +0xe8.
const ROWS: usize = 0x8;
const LEN: usize = 0x10;
const COUNT: usize = 0x30;
const ROW: usize = 0x100;
const ROW_KEY: usize = 0xe8;

/// Vectors (capacity +0, pointer +8, length +0x10): 0x3d67010 (rows
/// 0x30), 0x3d68390 and 0x3d66e80 (rows 0x10).
const VEC_PTR: usize = 0x8;
const VEC_LEN: usize = 0x10;
const LEVEL_ROW: usize = 0x30;
const PAIR_ROW: usize = 0x10;

/// Borrowed allocations: vector, row, map and string buffers, tree nodes.
pub(super) type Allocs<'a> = &'a BTreeMap<u64, &'a [u8]>;

pub(super) fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

pub(super) fn at(path: &[u64], index: u64) -> Vec<u64> {
    let mut p = path.to_vec();
    p.push(index);
    p
}

/// 0x141bdb0: the packed chrono date (year << 13 | ordinal << 4 | flags)
/// is written as its 4-byte day number from the Common Era (day 1 is
/// 0001-01-01), with years before 1 shifted by 400-year cycles.
pub(super) fn days_from_ce(packed: u32) -> i32 {
    let mut year = i64::from(packed as i32 >> 13) - 1;
    let ordinal = i64::from((packed >> 4) & 0x1ff);
    let mut days = 0i64;
    if year < 0 {
        let cycles = 1 + (-year) / 400;
        year += cycles * 400;
        days -= cycles * 146_097;
    }
    let hundreds = year / 100;
    (days + ((year * 1461) >> 2) - hundreds + (hundreds >> 2) + ordinal) as i32
}

/// Leaf streams by raw path below `ftr`, as in the `blp` reader.
#[derive(Default)]
pub(super) struct Sink(BTreeMap<Vec<u64>, Stream>);

impl Sink {
    pub(super) fn put(&mut self, path: &[u64], bytes: &[u8]) {
        self.0
            .entry(path.to_vec())
            .or_insert_with(Stream::new)
            .append(bytes);
    }

    /// Qword writer 0x14199b0 and binary64 writer 0x1419900 append the
    /// eight stored bytes.
    pub(super) fn qword(&mut self, path: &[u64], b: &[u8], off: usize) {
        self.put(path, &b[off..off + 8]);
    }

    /// 0x3d5e950.
    pub(super) fn clock(&mut self, path: &[u64], b: &[u8], off: usize) {
        self.0
            .entry(path.to_vec())
            .or_insert_with(Stream::new)
            .time(&b[off..off + 12]);
    }

    pub(super) fn date(&mut self, path: &[u64], b: &[u8], off: usize) {
        let packed = u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
        self.put(path, &days_from_ce(packed).to_le_bytes());
    }

    /// Qword in child 0, zero-sized field in child 1 (0x47126a0, 0x46f5490,
    /// 0x43c6a50).
    pub(super) fn unit(&mut self, path: &[u64], b: &[u8], off: usize) {
        self.qword(&at(path, 0), b, off);
        self.put(&at(path, 1), &[]);
    }

    /// 0x37ba2c0: four binary64 values at +0, +8, +0x10, +0x18.
    fn quad(&mut self, path: &[u64], b: &[u8], off: usize) {
        for i in 0..4 {
            self.qword(&at(path, i), b, off + 8 * i as usize);
        }
    }

    /// 0x141b610 -> 0x141a8c0: LE64 byte length, then the bytes. Local
    /// admission: the buffer is present and UTF-8.
    pub(super) fn string<'a>(&mut self, path: &[u64], s: &[u8], allocations: Allocs<'a>) -> Option<&'a [u8]> {
        let len = usize::try_from(word(s, 0x10)).ok()?;
        let bytes: &'a [u8] = if len == 0 {
            &[]
        } else {
            let id = word(s, 8);
            if id == 0 {
                return None;
            }
            allocations.get(&id)?.get(..len)?
        };
        std::str::from_utf8(bytes).ok()?;
        self.put(path, &s[0x10..0x18]);
        self.put(path, bytes);
        Some(bytes)
    }

    /// Payload in child 0 when `some`, the tag (static tuples 0x648e5d8 = 1,
    /// 0x648e5e8 = 0) in child 1 on both arms.
    pub(super) fn tagged(&mut self, path: &[u64], some: bool, payload: impl FnOnce(&mut Self, &[u64])) {
        if some {
            payload(self, &at(path, 0));
        }
        self.put(&at(path, 1), &u64::from(some).to_le_bytes());
    }

    /// 0x4514470: byte tag 1 is Some, payload at +1. 0x4514070: low dword
    /// 1 is Some, payload at +8. Local admission, not a claim about the
    /// native visitors: the tag is 0 or 1.
    fn option(
        &mut self,
        path: &[u64],
        tag: u32,
        payload: impl FnOnce(&mut Self, &[u64]),
    ) -> Option<()> {
        if tag > 1 {
            return None;
        }
        self.tagged(path, tag == 1, payload);
        Some(())
    }

    /// 0x4511e20: Address BTreeSet, members in child 0 (omitted while empty),
    /// stored count word +0x10 in child 1.
    pub(super) fn address_set(&mut self, path: &[u64], field: &[u8], nodes: Allocs<'_>) -> Option<()> {
        let members = self.0.entry(at(path, 0)).or_insert_with(Stream::new);
        address_sets::append_members(field, nodes, &mut BTreeSet::new(), members)?;
        self.put(&at(path, 1), &field[16..24]);
        Some(())
    }

    pub(super) fn finish(self) -> Vec<(Vec<u64>, ReductionNode)> {
        self.0
            .into_iter()
            .filter_map(|(path, stream)| Some((path, stream.finish()?)))
            .collect()
    }
}

/// Rows whose paths share a prefix of length `depth`, grouped by the next
/// index; a path that ends there is a leaf.
pub(super) fn branch(leaves: &[(Vec<u64>, ReductionNode)], depth: usize) -> Vec<ReductionRow> {
    let mut rows = Vec::new();
    let mut start = 0;
    while start < leaves.len() {
        let index = leaves[start].0[depth];
        let end = start + leaves[start..].partition_point(|(p, _)| p[depth] == index);
        let group = &leaves[start..end];
        let value = if group.len() == 1 && group[0].0.len() == depth + 1 {
            group[0].1.clone()
        } else {
            ReductionNode::Nested(branch(group, depth + 1))
        };
        rows.push(ReductionRow { index, value });
        start = end;
    }
    rows
}

/// One map visit (0x41adc70 lanes): the caller writes each key into
/// child 0 and each value into child 1; the count word +0x18 goes to
/// child 2.
pub(super) fn map<'a>(
    sink: &mut Sink,
    path: &[u64],
    field: &[u8],
    m: &Map,
    allocations: Allocs<'a>,
    mut entry: impl FnMut(&mut Sink, &'a [u8], &'a [u8]) -> Option<()>,
) -> Option<()> {
    let map = &field[..32];
    ring_maps::slot_entries(map, m.stride, m.key, m.offset, m.slots, allocations, |k, v| {
        entry(sink, k, v)
    })?;
    sink.put(&at(path, 2), &map[24..32]);
    Some(())
}

/// One vector visit (0x41ae280 lanes): elements in child 0, the length as
/// a qword (0x6479f20) in child 1. Local admission: a nonempty vector
/// needs its buffer.
fn vector<'a>(
    sink: &mut Sink,
    path: &[u64],
    field: &[u8],
    stride: usize,
    allocations: Allocs<'a>,
    mut element: impl FnMut(&mut Sink, &[u64], &'a [u8]),
) -> Option<()> {
    let len = usize::try_from(word(field, VEC_LEN)).ok()?;
    if len != 0 {
        let id = word(field, VEC_PTR);
        if id == 0 {
            return None;
        }
        let rows = allocations.get(&id)?.get(..len.checked_mul(stride)?)?;
        for row in rows.chunks_exact(stride) {
            element(sink, &at(path, 0), row);
        }
    }
    sink.put(&at(path, 1), &field[VEC_LEN..VEC_LEN + 8]);
    Some(())
}

/// 0x3714150 and 0x3716710: two binary64 values, +0 then +8.
fn pair(sink: &mut Sink, path: &[u64], b: &[u8]) {
    sink.qword(&at(path, 0), b, 0);
    sink.qword(&at(path, 1), b, 8);
}

/// 0x37163e0: the 176-byte child 0, eight lanes (runner 0x41ae850).
fn book<'a>(sink: &mut Sink, path: &[u64], b: &[u8], allocations: Allocs<'a>) -> Option<()> {
    let p = |i| at(path, i);
    sink.quad(&p(0), b, 0x68); // 0x6468f48 -> 0x37ba2c0
    // 0x646a098 -> 0x3714c90: vectors at +0 (0x3d67010) and +0x18 (0x3d68390).
    vector(sink, &at(&p(1), 0), &b[0..0x18], LEVEL_ROW, allocations, |s, q, e| {
        // 0x6479f70 -> 0x3714480: unit +0x20, four binary64 +0, binary64 +0x28.
        s.unit(&at(q, 0), e, 0x20);
        s.quad(&at(q, 1), e, 0);
        s.qword(&at(q, 2), e, 0x28);
    })?;
    vector(sink, &at(&p(1), 1), &b[0x18..0x30], PAIR_ROW, allocations, pair)?;
    sink.qword(&p(2), b, 0x88); // 0x64679d8
    sink.qword(&p(3), b, 0x90);
    sink.put(&p(4), &b[0x98..0xac]); // 0x646a0c0, Address
    let prices = p(5);
    map(sink, &prices, &b[0x48..0x68], &PRICES, allocations, |s, k, v| {
        s.put(&at(&prices, 0), k);
        s.qword(&at(&prices, 1), v, 0); // 0x64742b8
        Some(())
    })?;
    // 0x646a110 -> 0x37b95c0: one child, the vector visitor 0x3d66e80.
    vector(sink, &at(&p(6), 0), &b[0x30..0x48], PAIR_ROW, allocations, pair)?;
    sink.put(&p(7), &b[0xac..0xad]); // 0x6465390
    Some(())
}

/// 0x3d1ead0: the 72-byte payload of 0x4513cf0, three lanes.
fn band(sink: &mut Sink, path: &[u64], b: &[u8]) {
    sink.quad(&at(path, 0), b, 0);
    sink.quad(&at(path, 1), b, 0x20);
    sink.date(&at(path, 2), b, 0x40); // 0x6476f30 -> 0x150d550 -> 0x141bdb0
}

/// 0x3d223e0: the 224-byte table record, five lanes (0x41ad070).
fn record<'a>(sink: &mut Sink, path: &[u64], r: &[u8], allocations: Allocs<'a>) -> Option<()> {
    let p = |i| at(path, i);
    // 0x6475b60 -> 0x4514470: Address payload at +0xc5.
    sink.option(&p(0), u32::from(r[0xc4]), |s, q| s.put(q, &r[0xc5..0xd9]))?;
    // 0x6478820 -> 0x4514070: payload 0x3d25b30 at +8 (four lanes).
    let tag = u32::from_le_bytes(r[0..4].try_into().unwrap());
    sink.option(&p(1), tag, |s, q| {
        let v = &r[8..0x80];
        s.quad(&at(q, 0), v, 0);
        s.qword(&at(q, 1), v, 0x20); // 0x6478bd8 -> 0x46f3230
        // 0x6478c00 -> 0x4513cf0: Some while the date dword at +0x40 is
        // nonzero, payload at +0.
        let some = v[0x68..0x6c] != [0; 4];
        s.tagged(&at(q, 2), some, |s, q| band(s, q, &v[0x28..0x70]));
        s.qword(&at(q, 3), v, 0x70); // 0x64742b8
    })?;
    let shares = p(2);
    map(sink, &shares, &r[0x80..0xa0], &SHARES, allocations, |s, k, v| {
        s.put(&at(&shares, 0), k);
        s.qword(&at(&shares, 1), v, 0); // 0x6477228 -> 0x4303b70
        Some(())
    })?;
    // 0x6478870 -> 0x4514bf0: Some while the date dword is nonzero.
    let some = r[0xc0..0xc4] != [0; 4];
    sink.tagged(&p(3), some, |s, q| s.date(q, r, 0xc0));
    let epochs = p(4);
    map(sink, &epochs, &r[0xa0..0xc0], &EPOCHS, allocations, |s, k, v| {
        s.put(&at(&epochs, 0), k);
        // 0x6477d68 -> 0x3d268b0: qword +0, five units +8..+0x28.
        let q = at(&epochs, 1);
        s.qword(&at(&q, 0), v, 0);
        for i in 1..6 {
            s.unit(&at(&q, i), v, 8 * i as usize);
        }
        Some(())
    })
}

/// 0x46a1ac0: rows of 0x100 bytes, Address key in child 0, record in
/// child 1, the count word +0x30 in child 2. Local admission: a nonempty
/// table needs its row buffer and distinct keys.
fn table<'a>(sink: &mut Sink, path: &[u64], field: &[u8], allocations: Allocs<'a>) -> Option<()> {
    let len = usize::try_from(word(field, LEN)).ok()?;
    if len != 0 {
        let id = word(field, ROWS);
        if id == 0 {
            return None;
        }
        let rows = allocations.get(&id)?.get(..len.checked_mul(ROW)?)?;
        let mut seen = BTreeSet::new();
        for row in rows.chunks_exact(ROW) {
            let key = &row[ROW_KEY..ROW_KEY + 20];
            if !seen.insert(key) {
                return None;
            }
            sink.put(&at(path, 0), key);
            record(sink, &at(path, 1), row, allocations)?;
        }
    }
    sink.put(&at(path, 2), &field[COUNT..COUNT + 8]);
    Some(())
}

/// 0x3d267c0: the 80-byte value of the map at ftr +0xf8, five lanes.
fn named<'a>(sink: &mut Sink, path: &[u64], v: &[u8], allocations: Allocs<'a>) -> Option<()> {
    let p = |i| at(path, i);
    sink.string(&p(0), &v[0..0x18], allocations)?;
    sink.qword(&p(1), v, 0x38);
    let stamps = p(2);
    map(sink, &stamps, &v[0x18..0x38], &STAMPS, allocations, |s, k, value| {
        s.put(&at(&stamps, 0), k);
        // 0x6476be8 -> 0x3d26730: one child, the clock visitor 0x3d5e950.
        s.clock(&at(&at(&stamps, 1), 0), value, 0);
        Some(())
    })?;
    sink.qword(&p(3), v, 0x40);
    sink.qword(&p(4), v, 0x48);
    Some(())
}

/// The `ftr` child. `None` when a map, vector, set, the table, a string
/// or an option tag is not consistent (local admission).
pub(super) fn subtree(
    b: &[u8],
    nodes: &BTreeMap<u64, &[u8]>,
    allocations: &BTreeMap<u64, &[u8]>,
) -> Option<ReductionNode> {
    let mut sink = Sink::default();
    book(&mut sink, &[BOOK.0], &b[BOOK.1..BOOK.1 + 0xb0], allocations)?;
    table(&mut sink, &[TABLE.0], &b[TABLE.1..TABLE.1 + 0x48], allocations)?;

    let (i, off) = NAMED;
    map(&mut sink, &[i], &b[off..off + 32], &NAMED_MAP, allocations, |s, k, v| {
        s.put(&[i, 0], k);
        named(s, &[i, 1], v, allocations)
    })?;

    let (i, off) = ALIASES;
    let mut names = BTreeSet::new();
    map(&mut sink, &[i], &b[off..off + 32], &ALIAS_MAP, allocations, |s, k, v| {
        // Distinct key bytes, not only distinct String headers.
        if !names.insert(s.string(&[i, 0], k, allocations)?) {
            return None;
        }
        s.put(&[i, 1], &v[..20]);
        Some(())
    })?;

    sink.qword(&[WORD.0], b, WORD.1);
    for (i, off) in UNITS {
        sink.unit(&[i], b, off);
    }

    let (i, off) = NESTED;
    map(&mut sink, &[i], &b[off..off + 32], &OUTER, allocations, |s, k, v| {
        s.put(&[i, 0], k);
        // 0x64759f8 -> 0x3c6a340: every user's inner map shares [i, 1].
        map(s, &[i, 1], &v[..32], &INNER, allocations, |s, key, value| {
            s.put(&[i, 1, 0], key);
            s.unit(&[i, 1, 1], value, 0); // 0x6476f58 -> 0x43c6a50
            Some(())
        })
    })?;
    sink.put(&[BYTE.0], &b[BYTE.1..BYTE.1 + 1]);

    let mut rows = branch(&sink.finish(), 0);
    let set = address_sets::subtree(&b[SET.1..SET.1 + 24], nodes)?;
    let at = rows.partition_point(|r| r.index < SET.0);
    rows.insert(at, ReductionRow { index: SET.0, value: set });
    Some(ReductionNode::Nested(rows))
}
