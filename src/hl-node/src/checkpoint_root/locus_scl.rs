//! Locus child 2 `scl` (`SpotClearinghouse`) at Locus +0x80: descriptor
//! 0x64793d0 (`0x5f0` bytes, drop 0x3d12d90), constructor 0x3bca2d0
//! (`[0x3bca2d0, 0x3bca365)`, 14 children), visitor 0x3bca370
//! (`[0x3bca370, 0x3bca79b)`), packet RE-009-i11359-compact-locus-scl.
//!
//! Covers all 14 children both empty and populated:
//! - `[0]` `+0x010` (`0x360` B, `0x3d1cac0`): `SpotMeta` (14 children, including
//!   universe/tokens vectors, 7 maps, 2 `BTreeSet<u64>`, 1 bool, nested `0x1d8`-byte
//!   21-child struct `0x3b84370`, and an indexed Address->String table `0x46a5350`).
//! - `[1]` `+0x370` (`0x48` B, `0x46a2cc0`): `user_states` indexed table (stride `0x70`,
//!   Address key `+0x58`, 3-lane record `0x3d2e1e0` at `+0x00`).
//! - `[2]` `+0x4d0` (`0x20` B, `0x3c650b0`): `Date -> (qword, qword)` map.
//! - `[3]` `+0x4f0` (`0x20` B, `0x3c67270`): `u64 -> 0x58B` (`0x3d38b70`) map.
//! - `[4]`, `[5]` `+0x510`, `+0x530` (`0x20` B each, `0x3c6a340`): `u64 -> qword-and-unit` maps.
//! - `[6]` `+0x000` (`0x10` B, `0x4513df0`): `Option<u64>` (low dword tag `0`/`1`, payload `+8`).
//! - `[7]` `+0x5c8` (`0x18` B, `0x4511e20`): `BTreeSet<Address>`.
//! - `[8]` `+0x550` (`0x20` B, `0x3c59160`): `Address -> Map<u64, qword-and-unit>`.
//! - `[9]` `+0x5b0` (`0x18` B, `0x4306a30`): `(u64, PackedDateTime)` pair (tail `+0x14..+0x18` unread).
//! - `[10]` `+0x5e0` (`0x10` B, `0x4513470`): niche `Option<(u64, NonZeroU64)>` (`word(+0) == 0`
//!   is `None`; `Some` visits `0x4306170` with `[0] = +8` and `[1] = +0`).
//! - `[11]` `+0x570` (`0x20` B, `0x3c64930`): `u64 -> (Address, u8)` (`0x3d1e8b0`) map.
//! - `[12]` `+0x590` (`0x20` B, `0x3b836c0`): `Address -> BTreeSet<u64>` map.
//! - `[13]` `+0x3b8` (`0x118` B, `0x3bcd150`): `soh` (5 lanes: 3 indexed tables `0x46a5b10`,
//!   `0x46a2280`, `0x46a3ec0` and 2 `VecDeque<u64>` `0x450e540`, `0x450e130`).
use super::locus_ftr::{Allocs, Map, Sink, at, branch, map, word};
use node115_abci::abci_hash::ReductionNode;
use node115_rmp_ring_slices::ring_slices;
use std::collections::BTreeSet;

/// Offset of `scl` from the Locus base (`captures.tsv` row 0.2).
pub(super) const SCL: usize = 0x80;
/// Descriptor 0x64793d0 size (`[0x80, 0x670)`, immediately before `blp`).
pub(super) const SCL_LEN: usize = 0x5f0;

/// Top-level 14 child offsets inside `scl` (visitor 0x3bca370).
const META: usize = 0x10;
const META_LEN: usize = 0x360;
const USER_STATES: usize = 0x370;
const DAILY_VOLUMES: usize = 0x4d0;
const TOKEN_HOLDINGS: usize = 0x4f0;
const TOKEN_UNITS_A: usize = 0x510;
const TOKEN_UNITS_B: usize = 0x530;
const OPT_WORD: usize = 0x0;
const ADDR_SET: usize = 0x5c8;
const USER_TOKEN_UNITS: usize = 0x550;
const CLOCK_PAIR: usize = 0x5b0;
const OPT_NONZERO_PAIR: usize = 0x5e0;
const TOKEN_ADDR_BYTE: usize = 0x570;
const USER_U64_SETS: usize = 0x590;
const SOH: usize = 0x3b8;
const SOH_LEN: usize = 0x118;

/// `[0]` `SpotMeta` (0x3d1cac0, `0x360` B) child offsets.
const META_PAIR_VEC: usize = 0x0;
const META_TOKEN_VEC: usize = 0x18;
const META_BYTES16_MAP: usize = 0x268;
const META_U64_VEC: usize = 0x30;
const META_FLAG: usize = 0x358;
const META_UNIT_MAP: usize = 0x288;
const META_U64_SET_A: usize = 0x328;
const META_STR_ADDR_MAP: usize = 0x2a8;
const META_CLOCK_MAP: usize = 0x2c8;
const META_U64_SET_B: usize = 0x340;
const META_ENUM2_MAP: usize = 0x2e8;
const META_DEPLOY: usize = 0x48;
const META_DEPLOY_LEN: usize = 0x1d8;
const META_STATS_MAP: usize = 0x308;
const META_ADDR_STR_TABLE: usize = 0x220;

/// `[0.11]` `0x3b84370` (`0x1d8` B, 21 children) offsets.
const DEPLOY_WORDS: [(u64, usize); 11] = [
    (0, 0x160),
    (1, 0x168),
    (2, 0x170),
    (4, 0x178),
    (5, 0x180),
    (7, 0x188),
    (8, 0x190),
    (9, 0x198),
    (10, 0x1a0),
    (11, 0x1a8),
    (12, 0x1b0),
];
const DEPLOY_BOOLS: [(u64, usize); 3] = [(3, 0x1d0), (6, 0x1d1), (13, 0x1d2)];
const DEPLOY_WRAPPER: usize = 0x120;
const DEPLOY_ADDR_REC_MAP: usize = 0x140;
const DEPLOY_U64_SET: usize = 0x1b8;
const DEPLOY_TABLE_A: usize = 0x0;
const DEPLOY_TABLE_B: usize = 0x48;
const DEPLOY_TABLE_C: usize = 0x90;
const DEPLOY_TABLE_D: usize = 0xd8;

/// `[13]` `soh` (0x3bcd150, `0x118` B, 5 lanes) offsets.
const SOH_TABLE_A: usize = 0x0;
const SOH_TABLE_B: usize = 0x48;
const SOH_TABLE_C: usize = 0x90;
const SOH_DEQUE_A: usize = 0xd8;
const SOH_DEQUE_B: usize = 0xf8;

/// Vector and table header words.
const VEC_PTR: usize = 0x8;
const VEC_LEN: usize = 0x10;
const TABLE_ROWS: usize = 0x8;
const TABLE_LEN: usize = 0x10;
const TABLE_COUNT: usize = 0x30;

/// Vector element strides.
const PAIR_CLOCK_STRIDE: usize = 0x20; // 0x3d674f0 -> 0x3d1ca50
const TOKEN_INFO_STRIDE: usize = 0x158; // 0x3d6b5c0 -> 0x3d1d470
const U64_VEC_STRIDE: usize = 0x8; // 0x3d671b0, 0x3d698a0
const STR_VEC_STRIDE: usize = 0x18; // 0x3d6a3f0

/// `BTreeSet<u64>` node geometry shared by 0x450f510, 0x450fc30, 0x4510730.
const U64_SET_PARENT: usize = 0x0;
const U64_SET_KEYS: usize = 0x8;
const U64_SET_PARENT_IDX: usize = 0x60;
const U64_SET_LEN: usize = 0x62;
const U64_SET_EDGES: usize = 0x68;

/// String / niche-`Option` sentinel (`1 << 63`).
pub(super) const NICHE_NONE: u64 = 1 << 63;

/// Indexed table row geometry (`0x46a*`): `(stride, key_off, key_len, val_off, val_len)`.
pub(super) struct Table {
    pub(super) stride: usize,
    pub(super) key_off: usize,
    pub(super) key_len: usize,
    pub(super) val_off: usize,
    pub(super) val_len: usize,
}

const TBL_USER_STATES: Table = Table { stride: 0x70, key_off: 0x58, key_len: 20, val_off: 0x0, val_len: 0x50 }; // 0x46a2cc0
const TBL_ADDR_STR: Table = Table { stride: 0x38, key_off: 0x20, key_len: 20, val_off: 0x0, val_len: 0x18 }; // 0x46a5350
const TBL_U64_U64: Table = Table { stride: 0x18, key_off: 0x8, key_len: 8, val_off: 0x10, val_len: 8 }; // 0x46a1300, 0x46a1ff0, 0x46a2280
const TBL_DEPLOY_C: Table = Table { stride: 0xa0, key_off: 0x98, key_len: 8, val_off: 0x0, val_len: 0x90 }; // 0x46a31e0
const TBL_DEPLOY_D: Table = Table { stride: 0x78, key_off: 0x70, key_len: 8, val_off: 0x0, val_len: 0x68 }; // 0x46a1d60
const TBL_SOH_A: Table = Table { stride: 0xc0, key_off: 0xb8, key_len: 8, val_off: 0x0, val_len: 0xb0 }; // 0x46a5b10
const TBL_SOH_C: Table = Table { stride: 0x60, key_off: 0x58, key_len: 8, val_off: 0x0, val_len: 0x50 }; // 0x46a3ec0

/// All 21 ring-or-tree map layouts (19 unique tree iterators).
const MAP_DATE_PAIR: Map = Map { stride: 0x18, key: 4, offset: 0x8, slots: (0xb0, 0xb8, 0x0, 0x10, 0xe6, 0xe8) }; // 0x3c650b0, 0x3c65830 (iter 0x37c4c80)
const MAP_HOLDINGS: Map = Map { stride: 0x60, key: 8, offset: 0x8, slots: (0x0, 0x8, 0x60, 0x58, 0x42a, 0x430) }; // 0x3c67270 (iter 0x37c9e40)
const MAP_ADDR_UNIT: Map = Map { stride: 0x20, key: 20, offset: 0x18, slots: (0x0, 0x60, 0x8, 0x8, 0x13e, 0x140) }; // 0x3c5b6f0 (iter 0x37c4430)
const MAP_U64_UNIT: Map = Map { stride: 0x10, key: 8, offset: 0x8, slots: (0x0, 0x8, 0x60, 0x8, 0xba, 0xc0) }; // 0x3c6a340, 0x3c6c8c0 (iter 0x37c3750)
const MAP_ADDR_INNER_UNIT: Map = Map { stride: 0x38, key: 20, offset: 0x18, slots: (0x160, 0x168, 0x0, 0x20, 0x246, 0x248) }; // 0x3c59160 (iter 0x37c3db0)
const MAP_U64_ADDR_BYTE: Map = Map { stride: 0x20, key: 8, offset: 0x8, slots: (0x0, 0x8, 0x64, 0x15, 0x62, 0x150) }; // 0x3c64930 (iter 0x37c98f0)
const MAP_ADDR_U64_SET: Map = Map { stride: 0x30, key: 20, offset: 0x18, slots: (0x0, 0x110, 0x8, 0x18, 0x1ee, 0x1f0) }; // 0x3b836c0 (iter 0x37c3960)
const MAP_U64_TRIPLE_UNIT: Map = Map { stride: 0x20, key: 8, offset: 0x8, slots: (0x0, 0x8, 0x60, 0x18, 0x16a, 0x170) }; // 0x3c632b0 (iter 0x37c4880)
const MAP_BYTES16_U64: Map = Map { stride: 0x18, key: 16, offset: 0x10, slots: (0xb0, 0x0, 0xb8, 0x8, 0x112, 0x118) }; // 0x3c5ef30 (iter 0x37c89b0)
const MAP_STR_ADDR: Map = Map { stride: 0x30, key: 24, offset: 0x18, slots: (0x0, 0x8, 0x110, 0x14, 0x1ee, 0x1f0) }; // 0x3c67dc0 (iter 0x37ca8e0)
const MAP_U64_CLOCK: Map = Map { stride: 0x18, key: 8, offset: 0x8, slots: (0x0, 0x8, 0x60, 0xc, 0xe6, 0xe8) }; // 0x3c6bd80 (iter 0x37c6e10)
const MAP_U64_ENUM2: Map = Map { stride: 0x10, key: 8, offset: 0x8, slots: (0x0, 0x8, 0x64, 0x1, 0x62, 0x70) }; // 0x3c54a00 (iter 0x37c3570)
const MAP_STR_OUTCOME: Map = Map { stride: 0x98, key: 24, offset: 0x18, slots: (0x580, 0x588, 0x0, 0x80, 0x692, 0x698) }; // 0x3c57350 (iter 0x37ce220)
const MAP_STR_ENUM7: Map = Map { stride: 0x20, key: 24, offset: 0x18, slots: (0x0, 0x8, 0x114, 0x1, 0x112, 0x120) }; // 0x3c56450 (iter 0x37c50e0)
const MAP_ADDR_DEPLOY: Map = Map { stride: 0x68, key: 20, offset: 0x18, slots: (0x370, 0x378, 0x0, 0x50, 0x456, 0x458) }; // 0x3c60d30 (iter 0x37c4200)
const MAP_ENUM5_SET: Map = Map { stride: 0x20, key: 1, offset: 0x8, slots: (0x0, 0x114, 0x8, 0x18, 0x112, 0x120) }; // 0x3c66370 (iter 0x37cd990)
const MAP_U64_STATS: Map = Map { stride: 0xa8, key: 8, offset: 0x8, slots: (0x6e0, 0x6e8, 0x0, 0xa0, 0x742, 0x748) }; // 0x3c4e0f0 (iter 0x37caf60)
const MAP_DATE_UNIT: Map = Map { stride: 0x10, key: 4, offset: 0x8, slots: (0x0, 0x60, 0x8, 0x8, 0x8e, 0x90) }; // 0x3c51940 (iter 0x37c67c0)
const MAP_DATE_STATS_ROW: Map = Map { stride: 0x28, key: 4, offset: 0x8, slots: (0x160, 0x168, 0x0, 0x20, 0x196, 0x198) }; // 0x3c63df0 (iter 0x37cc2e0)

pub(super) fn flag(sink: &mut Sink, path: &[u64], byte: u8) -> Option<()> {
    if byte > 1 {
        return None;
    }
    sink.put(path, &[byte]);
    Some(())
}

/// 1-byte enum written as LE64 discriminant into child 0 of a 1-child node
/// (`0x3d25c40` max 1, `0x3bcca10` max 4, `0x45049c0` max 6).
pub(super) fn byte_enum(sink: &mut Sink, path: &[u64], byte: u8, max: u8) -> Option<()> {
    if byte > max {
        return None;
    }
    sink.put(&at(path, 0), &u64::from(byte).to_le_bytes());
    Some(())
}

/// Fallible option helper for byte-tagged (`0x4514470`, `0x4514df0`, `0x4513d70`)
/// and dword-tagged (`0x4513df0`, `0x45140f0`, `0x4514770`) options.
pub(super) fn tagged_opt(
    sink: &mut Sink,
    path: &[u64],
    tag: u32,
    payload: impl FnOnce(&mut Sink, &[u64]) -> Option<()>,
) -> Option<()> {
    if tag > 1 {
        return None;
    }
    if tag == 1 {
        payload(sink, &at(path, 0))?;
    }
    sink.put(&at(path, 1), &u64::from(tag == 1).to_le_bytes());
    Some(())
}

/// Niche `Option` whose payload starts with a `String` capacity word at +0
/// (`0x45138f0`, `0x4513070`): `1 << 63` is `None`, `< 1 << 63` is `Some` at +0.
fn niche_cap_opt(
    sink: &mut Sink,
    path: &[u64],
    field: &[u8],
    payload: impl FnOnce(&mut Sink, &[u64]) -> Option<()>,
) -> Option<()> {
    let cap = word(field, 0);
    if cap > NICHE_NONE {
        return None;
    }
    let some = cap != NICHE_NONE;
    if some {
        payload(sink, &at(path, 0))?;
    }
    sink.put(&at(path, 1), &u64::from(some).to_le_bytes());
    Some(())
}

/// Fallible vector visitor (`0x3d674f0`, `0x3d6b5c0`, `0x3d671b0`, `0x3d698a0`,
/// `0x3d6a3f0`): elements stream into child 0, stored length LE64 into child 1.
pub(super) fn vec_visit<'a>(
    sink: &mut Sink,
    path: &[u64],
    field: &[u8],
    stride: usize,
    allocations: Allocs<'a>,
    mut elem: impl FnMut(&mut Sink, &[u64], &'a [u8]) -> Option<()>,
) -> Option<()> {
    let len = usize::try_from(word(field, VEC_LEN)).ok()?;
    if len != 0 {
        let id = word(field, VEC_PTR);
        if id == 0 {
            return None;
        }
        let rows = allocations.get(&id)?.get(..len.checked_mul(stride)?)?;
        let elem_path = at(path, 0);
        for row in rows.chunks_exact(stride) {
            elem(sink, &elem_path, row)?;
        }
    }
    sink.put(&at(path, 1), &field[VEC_LEN..VEC_LEN + 8]);
    Some(())
}

/// Indexed table visitor (`0x46a*`): keys in child 0, values in child 1,
/// count word at `+0x30` in child 2. Local admission rejects missing buffers
/// and duplicate keys.
pub(super) fn table<'a>(
    sink: &mut Sink,
    path: &[u64],
    field: &[u8],
    t: &Table,
    allocations: Allocs<'a>,
    mut visit_val: impl FnMut(&mut Sink, &[u64], &'a [u8]) -> Option<()>,
) -> Option<()> {
    let len = usize::try_from(word(field, TABLE_LEN)).ok()?;
    if len != 0 {
        let id = word(field, TABLE_ROWS);
        if id == 0 {
            return None;
        }
        let rows = allocations.get(&id)?.get(..len.checked_mul(t.stride)?)?;
        let mut seen = BTreeSet::new();
        let kp = at(path, 0);
        let vp = at(path, 1);
        for row in rows.chunks_exact(t.stride) {
            let key = &row[t.key_off..t.key_off + t.key_len];
            if !seen.insert(key) {
                return None;
            }
            sink.put(&kp, key);
            visit_val(sink, &vp, &row[t.val_off..t.val_off + t.val_len])?;
        }
    }
    sink.put(&at(path, 2), &field[TABLE_COUNT..TABLE_COUNT + 8]);
    Some(())
}

/// `BTreeSet<u64>` visitor (`0x450f510`, `0x450fc30`, `0x4510730`): keys in
/// child 0 (omitted while empty), stored count word `+0x10` in child 1.
struct U64SetWalk<'a, 's> {
    nodes: Allocs<'a>,
    visited: BTreeSet<u64>,
    keys: BTreeSet<u64>,
    count: usize,
    elem_path: Vec<u64>,
    sink: &'s mut Sink,
}

impl U64SetWalk<'_, '_> {
    fn visit(&mut self, id: u64, height: u64, parent: u64, edge: usize) -> Option<()> {
        if id == 0 || !self.visited.insert(id) {
            return None;
        }
        let bytes = *self.nodes.get(&id)?;
        bytes.get(..U64_SET_EDGES)?;
        let half = |off| u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap()) as usize;
        let len = half(U64_SET_LEN);
        if !(1..=11).contains(&len)
            || word(bytes, U64_SET_PARENT) != parent
            || (parent != 0 && half(U64_SET_PARENT_IDX) != edge)
        {
            return None;
        }
        if height > 0 {
            bytes.get(..U64_SET_EDGES + (len + 1) * 8)?;
        }
        for i in 0..=len {
            if height > 0 {
                let next = word(bytes, U64_SET_EDGES + i * 8);
                self.visit(next, height - 1, id, i)?;
            }
            if i < len {
                let off = U64_SET_KEYS + i * 8;
                let key = word(bytes, off);
                if self.keys.len() == self.count || !self.keys.insert(key) {
                    return None;
                }
                self.sink.put(&self.elem_path, &bytes[off..off + 8]);
            }
        }
        Some(())
    }
}

pub(super) fn u64_set(sink: &mut Sink, path: &[u64], field: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let count = usize::try_from(word(field, 0x10)).ok()?;
    if count != 0 {
        let height = word(field, 0x8);
        if height > u64::from(count.ilog2()) || count > allocations.len().saturating_mul(11) {
            return None;
        }
        let mut walk = U64SetWalk {
            nodes: allocations,
            visited: BTreeSet::new(),
            keys: BTreeSet::new(),
            count,
            elem_path: at(path, 0),
            sink,
        };
        walk.visit(word(field, 0), height, 0, 0)?;
        if walk.keys.len() != count {
            return None;
        }
    }
    sink.put(&at(path, 1), &field[0x10..0x18]);
    Some(())
}

/// `VecDeque<u64>` visitor (`0x450e130`, `0x450e540`): elements in child 0,
/// stored length `+0x18` in child 1.
fn u64_deque(sink: &mut Sink, path: &[u64], field: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let (cap, id, head, len) = (
        word(field, 0),
        word(field, 0x8),
        word(field, 0x10),
        word(field, 0x18),
    );
    if len != 0 {
        if id == 0 || len > cap || head >= cap.checked_mul(2)? {
            return None;
        }
        let bytes = usize::try_from(cap).ok()?.checked_mul(8)?;
        let buffer = allocations.get(&id)?.get(..bytes)?;
        let s = ring_slices(0, cap, head, len, 8);
        let first = buffer.get(s.first_start as usize..s.first_end as usize)?;
        let second = buffer.get(s.second_start as usize..s.second_end as usize)?;
        let elem_path = at(path, 0);
        for chunk in first.chunks_exact(8).chain(second.chunks_exact(8)) {
            sink.put(&elem_path, chunk);
        }
    }
    sink.put(&at(path, 1), &field[0x18..0x20]);
    Some(())
}

/// `0x3c6a340` / `0x3c6c8c0`: `u64 -> qword-and-unit` map.
fn u64_unit_map(sink: &mut Sink, path: &[u64], field: &[u8], allocations: Allocs<'_>) -> Option<()> {
    map(sink, path, field, &MAP_U64_UNIT, allocations, |s, k, v| {
        s.put(&at(path, 0), k);
        s.unit(&at(path, 1), v, 0);
        Some(())
    })
}

/// `0x3c650b0` / `0x3c65830`: `Date -> (qword, qword)` map (`0x37ba370` / `0x37baab0`).
fn date_pair_map(sink: &mut Sink, path: &[u64], field: &[u8], allocations: Allocs<'_>) -> Option<()> {
    map(sink, path, field, &MAP_DATE_PAIR, allocations, |s, k, v| {
        s.date(&at(path, 0), k, 0);
        let vp = at(path, 1);
        s.qword(&at(&vp, 0), v, 0);
        s.qword(&at(&vp, 1), v, 8);
        Some(())
    })
}

/// `0x3d1e8b0`: `(Address, u8)` (`0x15` B, 2 lanes).
fn addr_byte(sink: &mut Sink, path: &[u64], b: &[u8]) {
    sink.put(&at(path, 0), &b[..20]);
    sink.put(&at(path, 1), &b[0x14..0x15]);
}

/// `0x3d1d470`: `0x158`-byte token record inside `[0.1]` `Vec` (13 children).
fn token_info(sink: &mut Sink, path: &[u64], r: &[u8], allocations: Allocs<'_>) -> Option<()> {
    // [0] +0x142 (0x4514470): Option<Address> (byte tag + payload at +1).
    tagged_opt(sink, &at(path, 0), u32::from(r[0x142]), |s, p| {
        s.put(p, &r[0x143..0x143 + 20]);
        Some(())
    })?;
    // [1] +0x030 (0x3d1d860): String + u8 + u8.
    let p1 = at(path, 1);
    sink.string(&at(&p1, 0), &r[0x30..0x48], allocations)?;
    sink.put(&at(&p1, 1), &r[0x48..0x49]);
    sink.put(&at(&p1, 2), &r[0x49..0x4a]);
    // [2] +0x050 (0x3d698a0): Vec<u64>.
    vec_visit(sink, &at(path, 2), &r[0x50..0x68], U64_VEC_STRIDE, allocations, |s, p, e| {
        s.put(p, e);
        Some(())
    })?;
    // [3] +0x120 clock, [4] +0x0f0 unit, [5] +0x0f8 qword.
    sink.clock(&at(path, 3), r, 0x120);
    sink.unit(&at(path, 4), r, 0xf0);
    sink.qword(&at(path, 5), r, 0xf8);
    // [6] +0x12c (0x4513d70): Option<(Address, u8)> (byte tag + payload at +1).
    tagged_opt(sink, &at(path, 6), u32::from(r[0x12c]), |s, p| {
        addr_byte(s, p, &r[0x12d..0x12d + 0x15]);
        Some(())
    })?;
    // [7] +0x068 (0x45138f0): niche Option<String>.
    niche_cap_opt(sink, &at(path, 7), &r[0x68..0x80], |s, p| {
        s.string(p, &r[0x68..0x80], allocations)?;
        Some(())
    })?;
    // [8] +0x000 (0x45140f0): Option<qword-and-unit> (dword tag + payload at +8).
    let tag8 = u32::from_le_bytes(r[..4].try_into().unwrap());
    tagged_opt(sink, &at(path, 8), tag8, |s, p| {
        s.unit(p, r, 0x8);
        Some(())
    })?;
    // [9] +0x100 (0x4511e20): BTreeSet<Address>, [10] +0x118 qword.
    sink.address_set(&at(path, 9), &r[0x100..0x118], allocations)?;
    sink.qword(&at(path, 10), r, 0x118);
    // [11] +0x010 (0x4514770): Option<BTreeSet<Address>> (dword tag + payload at +8).
    let tag11 = u32::from_le_bytes(r[0x10..0x14].try_into().unwrap());
    tagged_opt(sink, &at(path, 11), tag11, |s, p| {
        s.address_set(p, &r[0x18..0x30], allocations)
    })?;
    // [12] +0x080 (0x4513070): niche Option<0x70B> -> 0x3d1e680 (5 lanes).
    let sub = &r[0x80..0xf0];
    niche_cap_opt(sink, &at(path, 12), sub, |s, p| {
        s.clock(&at(p, 0), sub, 0x60);
        s.string(&at(p, 1), &sub[0x0..0x18], allocations)?;
        s.string(&at(p, 2), &sub[0x18..0x30], allocations)?;
        niche_cap_opt(s, &at(p, 3), &sub[0x48..0x60], |s, q| {
            s.string(q, &sub[0x48..0x60], allocations)?;
            Some(())
        })?;
        vec_visit(s, &at(p, 4), &sub[0x30..0x48], STR_VEC_STRIDE, allocations, |s, q, e| {
            s.string(q, e, allocations)?;
            Some(())
        })
    })
}

/// `0x3b83570`: `0x90`-byte record shared by `[0.11.19]` and `[13.0]` (5 lanes).
fn deploy_spec_record(sink: &mut Sink, path: &[u64], r: &[u8], allocations: Allocs<'_>) -> Option<()> {
    // [0] +0x00 (0x46f4a70): [0x20B; 2] -> two 0x3b84950 elements into [0,0], count 2 into [0,1].
    let p0 = at(path, 0);
    let elem = at(&p0, 0);
    for off in [0usize, 0x20] {
        let item = &r[off..off + 0x20];
        // 0x3b84950: [0] qword +0x18, [1] String +0x00.
        sink.qword(&at(&elem, 0), item, 0x18);
        sink.string(&at(&elem, 1), &item[..0x18], allocations)?;
    }
    sink.put(&at(&p0, 1), &2u64.to_le_bytes());
    // [1] +0x40 String, [2] +0x58 String.
    sink.string(&at(path, 1), &r[0x40..0x58], allocations)?;
    sink.string(&at(path, 2), &r[0x58..0x70], allocations)?;
    // [3] +0x78 (0x4514df0): Option<Address> (byte tag + payload at +1).
    tagged_opt(sink, &at(path, 3), u32::from(r[0x78]), |s, p| {
        s.put(p, &r[0x79..0x79 + 20]);
        Some(())
    })?;
    // [4] +0x70 binary64 qword.
    sink.qword(&at(path, 4), r, 0x70);
    Some(())
}

/// `0x43d9e90`: 3-arm niche enum (`0x30` B) inside `[0.11.14.0]`.
fn niche_outcome_enum(sink: &mut Sink, path: &[u64], e: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let w0 = word(e, 0);
    if w0 < NICHE_NONE {
        // Arm 0: [String; 2] at +0 (0x46f4870) into [0], tag 0 into [2].
        let p0 = at(path, 0);
        sink.string(&at(&p0, 0), &e[0..0x18], allocations)?;
        sink.string(&at(&p0, 0), &e[0x18..0x30], allocations)?;
        sink.put(&at(&p0, 1), &2u64.to_le_bytes());
        sink.put(&at(path, 2), &0u64.to_le_bytes());
    } else if w0 == NICHE_NONE {
        // Arm 1: unit, tag 1 into [2].
        sink.put(&at(path, 2), &1u64.to_le_bytes());
    } else if w0 == NICHE_NONE + 1 {
        // Arm 2: String at +8 (0x43ce3f0) into [1], tag 2 into [2].
        sink.string(&at(path, 1), &e[0x8..0x20], allocations)?;
        sink.put(&at(path, 2), &2u64.to_le_bytes());
    } else {
        return None;
    }
    Some(())
}

/// `0x3b84370`: `[0.11]` `0x1d8`-byte 21-child struct inside `SpotMeta`.
fn meta_deploy(sink: &mut Sink, path: &[u64], d: &[u8], allocations: Allocs<'_>) -> Option<()> {
    for &(i, off) in &DEPLOY_WORDS {
        sink.qword(&at(path, i), d, off);
    }
    for &(i, off) in &DEPLOY_BOOLS {
        flag(sink, &at(path, i), d[off])?;
    }
    // [14] +0x120 (0x4428490): 1-child wrapper around String -> 0x43d3550 map (0x3c57350).
    let wmap = at(&at(path, 14), 0);
    let mut seen_outer = BTreeSet::new();
    map(sink, &wmap, &d[DEPLOY_WRAPPER..DEPLOY_WRAPPER + 32], &MAP_STR_OUTCOME, allocations, |s, k, v| {
        if !seen_outer.insert(s.string(&at(&wmap, 0), k, allocations)?) {
            return None;
        }
        // 0x43d3550 (4 lanes): [0] +0x50 niche enum, [1] +0x00 String, [2] +0x18 String, [3] +0x30 String->enum7 map.
        let vp = at(&wmap, 1);
        niche_outcome_enum(s, &at(&vp, 0), &v[0x50..0x80], allocations)?;
        s.string(&at(&vp, 1), &v[0x0..0x18], allocations)?;
        s.string(&at(&vp, 2), &v[0x18..0x30], allocations)?;
        let emap = at(&vp, 3);
        let mut seen_inner = BTreeSet::new();
        map(s, &emap, &v[0x30..0x50], &MAP_STR_ENUM7, allocations, |s, ek, ev| {
            if !seen_inner.insert(s.string(&at(&emap, 0), ek, allocations)?) {
                return None;
            }
            byte_enum(s, &at(&emap, 1), ev[0], 6)
        })
    })?;
    // [15] +0x140 (0x3c60d30): Address -> 0x3b84070 (5 lanes).
    let p15 = at(path, 15);
    map(sink, &p15, &d[DEPLOY_ADDR_REC_MAP..DEPLOY_ADDR_REC_MAP + 32], &MAP_ADDR_DEPLOY, allocations, |s, k, v| {
        s.put(&at(&p15, 0), k);
        let vp = at(&p15, 1);
        s.clock(&at(&vp, 0), v, 0x40);
        s.qword(&at(&vp, 1), v, 0x38);
        s.string(&at(&vp, 2), &v[0x0..0x18], allocations)?;
        flag(s, &at(&vp, 3), v[0x4c])?;
        let emap = at(&vp, 4);
        map(s, &emap, &v[0x18..0x38], &MAP_ENUM5_SET, allocations, |s, ek, ev| {
            byte_enum(s, &at(&emap, 0), ek[0], 4)?;
            s.address_set(&at(&emap, 1), ev, allocations)
        })
    })?;
    // [16] +0x1b8: BTreeSet<u64> (0x4510730).
    u64_set(sink, &at(path, 16), &d[DEPLOY_U64_SET..DEPLOY_U64_SET + 24], allocations)?;
    // [17] +0x000 (0x46a1300) and [18] +0x048 (0x46a1ff0): u64 -> u64 tables.
    for (idx, off) in [(17u64, DEPLOY_TABLE_A), (18, DEPLOY_TABLE_B)] {
        table(sink, &at(path, idx), &d[off..off + 0x48], &TBL_U64_U64, allocations, |s, vp, v| {
            s.put(vp, v);
            Some(())
        })?;
    }
    // [19] +0x090 (0x46a31e0): u64 -> 0x3b83570 table.
    table(sink, &at(path, 19), &d[DEPLOY_TABLE_C..DEPLOY_TABLE_C + 0x48], &TBL_DEPLOY_C, allocations, |s, vp, v| {
        deploy_spec_record(s, vp, v, allocations)
    })?;
    // [20] +0x0d8 (0x46a1d60): u64 -> 0x3b83f80 (5 lanes) table.
    table(sink, &at(path, 20), &d[DEPLOY_TABLE_D..DEPLOY_TABLE_D + 0x48], &TBL_DEPLOY_D, allocations, |s, vp, v| {
        s.string(&at(vp, 0), &v[0x0..0x18], allocations)?;
        s.string(&at(vp, 1), &v[0x18..0x30], allocations)?;
        s.qword(&at(vp, 2), v, 0x30);
        u64_set(s, &at(vp, 3), &v[0x38..0x50], allocations)?;
        u64_set(s, &at(vp, 4), &v[0x50..0x68], allocations)
    })
}

/// `0x3d1cac0`: `[0]` `SpotMeta` (`0x360` B, 14 children).
fn spot_meta(sink: &mut Sink, path: &[u64], m: &[u8], allocations: Allocs<'_>) -> Option<()> {
    // [0] +0x000 (0x3d674f0): Vec<([u64; 2], PackedDateTime)> (0x3d1ca50).
    vec_visit(sink, &at(path, 0), &m[META_PAIR_VEC..META_PAIR_VEC + 24], PAIR_CLOCK_STRIDE, allocations, |s, p, e| {
        let p0 = at(p, 0);
        s.qword(&at(&p0, 0), e, 0);
        s.qword(&at(&p0, 0), e, 8);
        s.put(&at(&p0, 1), &2u64.to_le_bytes());
        s.clock(&at(p, 1), e, 0x10);
        Some(())
    })?;
    // [1] +0x018 (0x3d6b5c0): Vec<0x158B> (0x3d1d470).
    vec_visit(sink, &at(path, 1), &m[META_TOKEN_VEC..META_TOKEN_VEC + 24], TOKEN_INFO_STRIDE, allocations, |s, p, e| {
        token_info(s, p, e, allocations)
    })?;
    // [2] +0x268 (0x3c5ef30): [u8; 16] -> u64 map.
    let p2 = at(path, 2);
    map(sink, &p2, &m[META_BYTES16_MAP..META_BYTES16_MAP + 32], &MAP_BYTES16_U64, allocations, |s, k, v| {
        s.put(&at(&p2, 0), k);
        s.qword(&at(&p2, 1), v, 0);
        Some(())
    })?;
    // [3] +0x030 (0x3d671b0): Vec<u64>.
    vec_visit(sink, &at(path, 3), &m[META_U64_VEC..META_U64_VEC + 24], U64_VEC_STRIDE, allocations, |s, p, e| {
        s.put(p, e);
        Some(())
    })?;
    // [4] +0x358: bool.
    flag(sink, &at(path, 4), m[META_FLAG])?;
    // [5] +0x288 (0x3c6c8c0): u64 -> qword-and-unit map (0x3f7a8b0).
    u64_unit_map(sink, &at(path, 5), &m[META_UNIT_MAP..META_UNIT_MAP + 32], allocations)?;
    // [6] +0x328 (0x4510730): BTreeSet<u64>.
    u64_set(sink, &at(path, 6), &m[META_U64_SET_A..META_U64_SET_A + 24], allocations)?;
    // [7] +0x2a8 (0x3c67dc0): String -> Address map (distinct string bytes).
    let p7 = at(path, 7);
    let mut seen_names = BTreeSet::new();
    map(sink, &p7, &m[META_STR_ADDR_MAP..META_STR_ADDR_MAP + 32], &MAP_STR_ADDR, allocations, |s, k, v| {
        if !seen_names.insert(s.string(&at(&p7, 0), k, allocations)?) {
            return None;
        }
        s.put(&at(&p7, 1), &v[..20]);
        Some(())
    })?;
    // [8] +0x2c8 (0x3c6bd80): u64 -> PackedDateTime map.
    let p8 = at(path, 8);
    map(sink, &p8, &m[META_CLOCK_MAP..META_CLOCK_MAP + 32], &MAP_U64_CLOCK, allocations, |s, k, v| {
        s.put(&at(&p8, 0), k);
        s.clock(&at(&p8, 1), v, 0);
        Some(())
    })?;
    // [9] +0x340 (0x4510730): BTreeSet<u64>.
    u64_set(sink, &at(path, 9), &m[META_U64_SET_B..META_U64_SET_B + 24], allocations)?;
    // [10] +0x2e8 (0x3c54a00): u64 -> 2-arm enum (0x3d25c40).
    let p10 = at(path, 10);
    map(sink, &p10, &m[META_ENUM2_MAP..META_ENUM2_MAP + 32], &MAP_U64_ENUM2, allocations, |s, k, v| {
        s.put(&at(&p10, 0), k);
        byte_enum(s, &at(&p10, 1), v[0], 1)
    })?;
    // [11] +0x048 (0x3b84370): 21-child struct.
    meta_deploy(sink, &at(path, 11), &m[META_DEPLOY..META_DEPLOY + META_DEPLOY_LEN], allocations)?;
    // [12] +0x308 (0x3c4e0f0): u64 -> 0x3d25240 (8 lanes) map.
    let p12 = at(path, 12);
    map(sink, &p12, &m[META_STATS_MAP..META_STATS_MAP + 32], &MAP_U64_STATS, allocations, |s, k, v| {
        s.put(&at(&p12, 0), k);
        let vp = at(&p12, 1);
        s.put(&at(&vp, 0), &v[0x48..0x5c]);
        s.put(&at(&vp, 1), &v[0x5c..0x70]);
        s.put(&at(&vp, 2), &v[0x70..0x84]);
        s.put(&at(&vp, 3), &v[0x84..0x98]);
        flag(s, &at(&vp, 4), v[0x98])?;
        let dmap = at(&vp, 5);
        map(s, &dmap, &v[0x0..0x20], &MAP_DATE_UNIT, allocations, |s, dk, dv| {
            s.date(&at(&dmap, 0), dk, 0);
            s.unit(&at(&dmap, 1), dv, 0);
            Some(())
        })?;
        s.unit(&at(&vp, 6), v, 0x40);
        let rmap = at(&vp, 7);
        map(s, &rmap, &v[0x20..0x40], &MAP_DATE_STATS_ROW, allocations, |s, dk, dv| {
            s.date(&at(&rmap, 0), dk, 0);
            // 0x3d2b100 (4 lanes): unit +0, qword +8, unit +0x10, bool +0x18.
            let rv = at(&rmap, 1);
            s.unit(&at(&rv, 0), dv, 0);
            s.qword(&at(&rv, 1), dv, 8);
            s.unit(&at(&rv, 2), dv, 0x10);
            flag(s, &at(&rv, 3), dv[0x18])
        })
    })?;
    // [13] +0x220 (0x46a5350): Address -> String table.
    table(sink, &at(path, 13), &m[META_ADDR_STR_TABLE..META_ADDR_STR_TABLE + 0x48], &TBL_ADDR_STR, allocations, |s, vp, v| {
        s.string(vp, v, allocations)?;
        Some(())
    })
}

/// `0x3bcd150`: `[13]` `soh` (`0x118` B, 5 lanes).
fn soh(sink: &mut Sink, path: &[u64], s_buf: &[u8], allocations: Allocs<'_>) -> Option<()> {
    // [0] +0x000 (0x46a5b10): u64 -> 0x3bccf90 (3 lanes: 0x3b83570 +0, qword +0xa8, String +0x90).
    table(sink, &at(path, 0), &s_buf[SOH_TABLE_A..SOH_TABLE_A + 0x48], &TBL_SOH_A, allocations, |s, vp, v| {
        deploy_spec_record(s, &at(vp, 0), &v[0x0..0x90], allocations)?;
        s.qword(&at(vp, 1), v, 0xa8);
        s.string(&at(vp, 2), &v[0x90..0xa8], allocations)?;
        Some(())
    })?;
    // [1] +0x048 (0x46a2280): u64 -> u64 table.
    table(sink, &at(path, 1), &s_buf[SOH_TABLE_B..SOH_TABLE_B + 0x48], &TBL_U64_U64, allocations, |s, vp, v| {
        s.put(vp, v);
        Some(())
    })?;
    // [2] +0x090 (0x46a3ec0): u64 -> 0x3bcd090 (4 lanes: String +0, String +0x18, qword +0x30, BTreeSet<u64> +0x38).
    table(sink, &at(path, 2), &s_buf[SOH_TABLE_C..SOH_TABLE_C + 0x48], &TBL_SOH_C, allocations, |s, vp, v| {
        s.string(&at(vp, 0), &v[0x0..0x18], allocations)?;
        s.string(&at(vp, 1), &v[0x18..0x30], allocations)?;
        s.qword(&at(vp, 2), v, 0x30);
        u64_set(s, &at(vp, 3), &v[0x38..0x50], allocations)
    })?;
    // [3] +0x0d8 (0x450e540) and [4] +0x0f8 (0x450e130): VecDeque<u64>.
    u64_deque(sink, &at(path, 3), &s_buf[SOH_DEQUE_A..SOH_DEQUE_A + 32], allocations)?;
    u64_deque(sink, &at(path, 4), &s_buf[SOH_DEQUE_B..SOH_DEQUE_B + 32], allocations)
}

/// Complete compact reader for Locus child 2 `scl` (`0x5f0` bytes).
pub(super) fn subtree(
    field: &[u8],
    nodes: Allocs<'_>,
    allocations: Allocs<'_>,
) -> Option<ReductionNode> {
    assert_eq!(field.len(), SCL_LEN);
    let mut sink = Sink::default();

    // [0] +0x010 SpotMeta (0x3d1cac0).
    spot_meta(&mut sink, &[0], &field[META..META + META_LEN], allocations)?;

    // [1] +0x370 user_states table (0x46a2cc0 -> 0x3d2e1e0).
    table(&mut sink, &[1], &field[USER_STATES..USER_STATES + 0x48], &TBL_USER_STATES, allocations, |s, vp, v| {
        // [0] +0x00 (0x3c632b0): u64 -> (unit, unit, unit) (0x3d37ce0).
        let p0 = at(vp, 0);
        map(s, &p0, &v[0x0..0x20], &MAP_U64_TRIPLE_UNIT, allocations, |s, k, tv| {
            s.put(&at(&p0, 0), k);
            let tvp = at(&p0, 1);
            s.unit(&at(&tvp, 0), tv, 0x0);
            s.unit(&at(&tvp, 1), tv, 0x8);
            s.unit(&at(&tvp, 2), tv, 0x10);
            Some(())
        })?;
        // [1] +0x20 (0x3c65830): Date -> (qword, qword).
        date_pair_map(s, &at(vp, 1), &v[0x20..0x40], allocations)?;
        // [2] +0x40 (0x37ba370): (qword, qword).
        let p2 = at(vp, 2);
        s.qword(&at(&p2, 0), v, 0x40);
        s.qword(&at(&p2, 1), v, 0x48);
        Some(())
    })?;

    // [2] +0x4d0 (0x3c650b0): Date -> (qword, qword).
    date_pair_map(&mut sink, &[2], &field[DAILY_VOLUMES..DAILY_VOLUMES + 32], allocations)?;

    // [3] +0x4f0 (0x3c67270): u64 -> 0x3d38b70 (3 lanes).
    map(&mut sink, &[3], &field[TOKEN_HOLDINGS..TOKEN_HOLDINGS + 32], &MAP_HOLDINGS, allocations, |s, k, v| {
        s.put(&[3, 0], k);
        // [0] +0x00 Address -> qword-and-unit (0x3c5b6f0).
        map(s, &[3, 1, 0], &v[0x0..0x20], &MAP_ADDR_UNIT, allocations, |s, ak, av| {
            s.put(&[3, 1, 0, 0], ak);
            s.unit(&[3, 1, 0, 1], av, 0);
            Some(())
        })?;
        // [1] +0x20 u64 -> qword-and-unit (0x3c6a340).
        u64_unit_map(s, &[3, 1, 1], &v[0x20..0x40], allocations)?;
        // [2] +0x40 BTreeSet<Address> (0x4511e20).
        s.address_set(&[3, 1, 2], &v[0x40..0x58], allocations)
    })?;

    // [4] +0x510 and [5] +0x530 (0x3c6a340): u64 -> qword-and-unit maps.
    u64_unit_map(&mut sink, &[4], &field[TOKEN_UNITS_A..TOKEN_UNITS_A + 32], allocations)?;
    u64_unit_map(&mut sink, &[5], &field[TOKEN_UNITS_B..TOKEN_UNITS_B + 32], allocations)?;

    // [6] +0x000 (0x4513df0): Option<u64> (low dword tag 0/1, payload +8).
    let tag6 = u32::from_le_bytes(field[OPT_WORD..OPT_WORD + 4].try_into().unwrap());
    tagged_opt(&mut sink, &[6], tag6, |s, p| {
        s.qword(p, field, OPT_WORD + 8);
        Some(())
    })?;

    // [7] +0x5c8 (0x4511e20): BTreeSet<Address> (uses top-level Address `nodes`).
    sink.address_set(&[7], &field[ADDR_SET..ADDR_SET + 24], nodes)?;

    // [8] +0x550 (0x3c59160): Address -> Map<u64, qword-and-unit>.
    map(&mut sink, &[8], &field[USER_TOKEN_UNITS..USER_TOKEN_UNITS + 32], &MAP_ADDR_INNER_UNIT, allocations, |s, k, v| {
        s.put(&[8, 0], k);
        u64_unit_map(s, &[8, 1], v, allocations)
    })?;

    // [9] +0x5b0 (0x4306a30): (u64, PackedDateTime); +0x14..+0x18 unread padding.
    sink.qword(&[9, 0], field, CLOCK_PAIR);
    sink.clock(&[9, 1], field, CLOCK_PAIR + 8);

    // [10] +0x5e0 (0x4513470 -> 0x4306170): niche Option<(u64, NonZeroU64)>.
    let opt10 = &field[OPT_NONZERO_PAIR..OPT_NONZERO_PAIR + 16];
    let some10 = word(opt10, 0) != 0;
    sink.tagged(&[10], some10, |s, p| {
        // 0x4306170: [0] qword +8, [1] NonZeroU64 +0.
        s.qword(&at(p, 0), opt10, 8);
        s.qword(&at(p, 1), opt10, 0);
    });

    // [11] +0x570 (0x3c64930): u64 -> (Address, u8) (0x3d1e8b0).
    map(&mut sink, &[11], &field[TOKEN_ADDR_BYTE..TOKEN_ADDR_BYTE + 32], &MAP_U64_ADDR_BYTE, allocations, |s, k, v| {
        s.put(&[11, 0], k);
        addr_byte(s, &[11, 1], v);
        Some(())
    })?;

    // [12] +0x590 (0x3b836c0): Address -> BTreeSet<u64> (0x4510730).
    map(&mut sink, &[12], &field[USER_U64_SETS..USER_U64_SETS + 32], &MAP_ADDR_U64_SET, allocations, |s, k, v| {
        s.put(&[12, 0], k);
        u64_set(s, &[12, 1], v, allocations)
    })?;

    // [13] +0x3b8 soh (0x3bcd150).
    soh(&mut sink, &[13], &field[SOH..SOH + SOH_LEN], allocations)?;

    Some(ReductionNode::Nested(branch(&sink.finish(), 0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn zero_scl_produces_all_fourteen_children() {
        let field = [0u8; SCL_LEN];
        let empty = BTreeMap::new();
        let ReductionNode::Nested(rows) = subtree(&field, &empty, &empty).unwrap() else {
            panic!("scl is a branch");
        };
        assert_eq!(rows.len(), 14);
        assert!(rows.iter().enumerate().all(|(i, r)| r.index == i as u64));
    }

    #[test]
    fn unread_padding_bytes_and_clock_flags_do_not_change_digest() {
        let empty = BTreeMap::new();
        let base = [0u8; SCL_LEN];
        let mut mutated = base;
        // [0.4] bool tail pad (+0x359..+0x360), [0.11] bool tail pad (+0x1d3..+0x1d8),
        // [9] clock low flag nibble & tail pad (+0x5bc..+0x5c8), [6] upper tag dword & None payload.
        mutated[META + 0x359..META + 0x360].fill(0xaa);
        mutated[META + META_DEPLOY + 0x1d3..META + META_DEPLOY + 0x1d8].fill(0xbb);
        mutated[CLOCK_PAIR + 8] ^= 0x0f;
        mutated[CLOCK_PAIR + 0x14..CLOCK_PAIR + 0x18].fill(0xcc);
        mutated[OPT_WORD + 4..OPT_WORD + 16].fill(0xdd);
        mutated[OPT_NONZERO_PAIR + 8..OPT_NONZERO_PAIR + 16].fill(0xee);
        assert_eq!(
            subtree(&base, &empty, &empty),
            subtree(&mutated, &empty, &empty)
        );
    }

    #[test]
    fn invalid_option_tags_and_bools_return_none() {
        let empty = BTreeMap::new();
        for (off, val) in [
            (OPT_WORD, 2u8),
            (META + META_FLAG, 2),
            (META + META_DEPLOY + 0x1d0, 2),
            (META + META_DEPLOY + 0x1d1, 2),
            (META + META_DEPLOY + 0x1d2, 2),
        ] {
            let mut bad = [0u8; SCL_LEN];
            bad[off] = val;
            assert_eq!(subtree(&bad, &empty, &empty), None, "off={off:#x}");
        }
    }
}
