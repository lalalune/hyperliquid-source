//! Root slot 31 `hyper_evm` at Exchange +0x1108: descriptor 0x64a8520
//! (`0x26d8` bytes, drop 0x5635bb0), constructor 0x566fe80
//! (`[0x566fe80, 0x566ff1c)`, 15 children), visitor 0x566ff20
//! (`[0x566ff20, 0x5670341)`), packet RE-009-i11359-compact-hyper-evm.
//!
//! Covers all 15 children under `#115` with cached-hash admission for the lazy
//! `OnceLock` fields:
//! - `[0]` (+0x0000, `0x1b40` B, 0x5209100): `[0.0]` 0x4d3e890 (`Some` tag 1
//!   wrapping three inline `0x810`-byte LtHash accumulators at +0xf8, +0xa00,
//!   +0x1308 -> 0x39168d0 -> 0x3714d60 -> 0x3716040), `[0.1]` +0x1b20
//!   ring-or-tree map `B256 -> B256` (0x4da08e0, iterator 0x513ee80).
//! - `[1]` (+0x1b40, `0x378` B, 0x4305850): cached `SealedHeader` hash. When
//!   the `OnceLock` state word at +0x300 equals 2, appends the 32 cached bytes
//!   at +0x309..+0x329. An uninitialized state (`!= 2`, which natively triggers
//!   `Header::hash_slow` via 0x43ccd70 -> 0x1426dc0 -> 0x1427910) returns
//!   `None` honestly.
//! - `[2]` (+0x1ec8) & `[3]` (+0x2278) (`0x3b0` B each, 0x43ca260, 3 lanes):
//!   `[0]` +0x378 (0x4305710: `Address -> Vec<0x160B>` map 0x3c53740/0x37c3960
//!   with `(Time, cached 5-arm Tx 0x43087c0/0x3ef3bd0)` rows, plus qword
//!   +0x20), `[1]` +0x3a0 (0x46f4560: qword +0x08 then qword +0x00), `[2]`
//!   +0x000 (0x45141f0: niche `Option<SealedHeader>`, dword tag 2 is `None`,
//!   otherwise `Some` via 0x4305850).
//! - `[4, 7, 10, 14]` (+0x26d0..+0x26d3, 0x1419d40): four bool bytes.
//! - `[5]` (+0x2628, 0x5aba2a0): `Vec<(B256, Address)>` (stride `0x38`, 0x37c2a20).
//! - `[6]` (+0x2640, 0x5aba4c0) & `[12]` (+0x2658, 0x57b9c00): `Vec` and
//!   `VecDeque` of `0xc0`-byte records (0x37bed40, 6 lanes including
//!   `Option<0x58B>` 0x4514b70 -> 0x44fe2f0 and raw `Bytes` 0x141bed0).
//! - `[8]` (+0x2698, 0x53306b0): `BTreeSet<(u8, u64)>` (0x586a0b0).
//! - `[9]` (+0x2678, 0x4da2e60): `Address -> qword-and-unit` map (iterator
//!   0x5133940, same layout as root slot 49).
//! - `[11]` (+0x26b0, 0x141b7c0): 32-byte raw leaf.
//! - `[13]` (+0x1eb8, 0x4d3ebe0): `Option<u64>` (same visitor as root slot 13).
use super::locus_ftr::{Allocs, Map, Sink, at, branch, map, word};
use node115_abci::abci_hash::{ReductionNode, ReductionRow};
use node115_rmp_ring_slices::ring_slices;
use std::collections::BTreeSet;

/// Root slot index and compact Exchange offset (`abci_hash_slots_115` slot 31).
const SLOT: u64 = 31;
const HYPER_EVM: usize = 0x1108;
const HYPER_EVM_LEN: usize = 0x26d8;

/// Top-level 15 child offsets inside `hyper_evm` (visitor 0x566ff20).
const STATE: usize = 0x0;
const STATE_LEN: usize = 0x1b40;
const LATEST_BLOCK: usize = 0x1b40;
const QUEUES: [(u64, usize); 2] = [(2, 0x1ec8), (3, 0x2278)];
const BOOLS: [(u64, usize); 4] = [(4, 0x26d0), (7, 0x26d1), (10, 0x26d2), (14, 0x26d3)];
const PAIR_VEC: usize = 0x2628;
const EVENT_VEC: usize = 0x2640;
const PAIR_SET: usize = 0x2698;
const WEI_MAP_OFF: usize = 0x2678;
const HASH32: usize = 0x26b0;
const EVENT_DEQUE: usize = 0x2658;
const OPT_WORD: usize = 0x1eb8;

/// `[0]` state (0x5209100): three `0x810`-byte LtHash records + `B256 -> B256` map.
const LTHASH_OFFSETS: [usize; 3] = [0xf8, 0xa00, 0x1308];
const LTHASH_LEN: usize = 0x810;
const LTHASH_ARRAY_LEN: usize = 0x800;
const STATE_MAP_OFF: usize = 0x1b20;
const STATE_HASH_MAP: Map = Map {
    stride: 0x40,
    key: 32,
    offset: 0x20,
    slots: (0x2c0, 0x0, 0x160, 0x20, 0x2ca, 0x2d0),
};

/// `[1]` / `[2.2]` / `[3.2]` cached `SealedHeader` (0x4305850 / 0x45141f0).
const SEALED_HEADER_LEN: usize = 0x378;
const SEALED_STATE_OFF: usize = 0x300;
const SEALED_STATE_READY: u64 = 2;
const SEALED_HASH_OFF: usize = 0x309;
const SEALED_OPT_NONE_TAG: u32 = 2;

/// `[2]` / `[3]` block queues (0x43ca260, `0x3b0` B).
const QUEUE_LEN: usize = 0x3b0;
const QUEUE_TX_GROUP: usize = 0x378;
const QUEUE_PAIR: usize = 0x3a0;
const TX_MAP: Map = Map {
    stride: 0x30,
    key: 20,
    offset: 0x18,
    slots: (0x0, 0x110, 0x8, 0x18, 0x1ee, 0x1f0),
};
const TX_ROW_STRIDE: usize = 0x160;
const TX_ENUM_OFF: usize = 0x10;
const TX_ENUM_LEN: usize = 0x150;
/// `0x3ef3bd0` jump table `0x7bec2c` (tags `0..=4`): 32B hash at `+off`,
/// u32 state at `+off + 0x20` (`0` = cached, nonzero triggers lazy hash).
const TX_CACHE_OFFSETS: [usize; 5] = [0xe8, 0xf8, 0x108, 0x128, 0x118];

/// `[5]` `Vec<(B256, Address)>` (0x5aba2a0 / 0x37c2a20).
const PAIR_VEC_STRIDE: usize = 0x38;

/// `[6]` `Vec<0xc0B>` (0x5aba4c0) & `[12]` `VecDeque<0xc0B>` (0x57b9c00).
const EVENT_STRIDE: usize = 0xc0;
const EVENT_OPT_OFF: usize = 0x28;
const EVENT_OPT_LEN: usize = 0x58;

/// `[8]` `BTreeSet<(u8, u64)>` (0x53306b0 / 0x586a0b0).
const PAIR_SET_KEY_STRIDE: usize = 0x10;
const PAIR_SET_PARENT: usize = 0xb0;
const PAIR_SET_PARENT_IDX: usize = 0xb8;
const PAIR_SET_LEN: usize = 0xba;
const PAIR_SET_EDGES: usize = 0xc0;

/// `[9]` `Address -> qword-and-unit` map (0x4da2e60, iterator 0x5133940).
const WEI_MAP: Map = Map {
    stride: 0x20,
    key: 20,
    offset: 0x18,
    slots: (0x0, 0x60, 0x8, 0x8, 0x13e, 0x140),
};

const VEC_PTR: usize = 0x8;
const VEC_LEN: usize = 0x10;

fn flag(sink: &mut Sink, path: &[u64], byte: u8) -> Option<()> {
    if byte > 1 {
        return None;
    }
    sink.put(path, &[byte]);
    Some(())
}

/// `0x4305850`: cached 32-byte header hash when `OnceLock` state word at +0x300
/// equals 2. Uninitialized state returns `None` rather than running `hash_slow`.
fn sealed_header(sink: &mut Sink, path: &[u64], header: &[u8]) -> Option<()> {
    if word(header, SEALED_STATE_OFF) != SEALED_STATE_READY {
        return None;
    }
    sink.put(path, &header[SEALED_HASH_OFF..SEALED_HASH_OFF + 32]);
    Some(())
}

/// `0x43087c0` -> `0x3ef3bd0` (table `0x7bec2c`): 5-arm cached transaction hash.
/// Local admission requires tag `0..=4` and state dword `== 0` (initialized).
fn cached_tx_hash(sink: &mut Sink, path: &[u64], tx: &[u8]) -> Option<()> {
    let tag = usize::try_from(word(tx, 0)).ok()?;
    let cache = *TX_CACHE_OFFSETS.get(tag)?;
    let state = u32::from_le_bytes(tx[cache + 0x20..cache + 0x24].try_into().unwrap());
    if state != 0 {
        return None;
    }
    sink.put(path, &tx[cache..cache + 0x20]);
    Some(())
}

/// `0x5209100`: child 0 wraps three `0x810`-byte LtHash accumulators under
/// `Some` (0x4d3e890 -> 0x39168d0 -> 0x3714d60 -> 0x3716040); child 1 is the
/// `B256 -> B256` ring-or-tree map at +0x1b20 (0x4da08e0).
fn state(sink: &mut Sink, path: &[u64], s: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let triple_opt = at(path, 0);
    let triple = at(&triple_opt, 0);
    for (i, &off) in LTHASH_OFFSETS.iter().enumerate() {
        let rec = &s[off..off + LTHASH_LEN];
        let rp = at(&triple, i as u64);
        sink.qword(&at(&rp, 0), rec, 0x800);
        sink.qword(&at(&rp, 1), rec, 0x808);
        let arr = at(&rp, 2);
        sink.put(&at(&arr, 0), &rec[..LTHASH_ARRAY_LEN]);
        sink.put(&at(&arr, 1), &(LTHASH_ARRAY_LEN as u64).to_le_bytes());
    }
    sink.put(&at(&triple_opt, 1), &1u64.to_le_bytes());

    let mp = at(path, 1);
    map(
        sink,
        &mp,
        &s[STATE_MAP_OFF..STATE_MAP_OFF + 32],
        &STATE_HASH_MAP,
        allocations,
        |s, k, v| {
            s.put(&at(&mp, 0), k);
            s.put(&at(&mp, 1), v);
            Some(())
        },
    )
}

/// Fallible vector visitor (`cap +0`, `ptr +8`, `len +0x10`): elements stream
/// into child 0, length LE64 into child 1.
fn vec_visit<'a>(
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

/// `0x43ca260`: 3-lane block queue (`0x3b0` bytes).
fn block_queue(sink: &mut Sink, path: &[u64], q: &[u8], allocations: Allocs<'_>) -> Option<()> {
    // [0] +0x378 (0x4305710): map Address -> Vec<0x160B> at +0, qword at +0x20.
    let p0 = at(path, 0);
    let tx_map_path = at(&p0, 0);
    map(
        sink,
        &tx_map_path,
        &q[QUEUE_TX_GROUP..QUEUE_TX_GROUP + 32],
        &TX_MAP,
        allocations,
        |s, k, v| {
            s.put(&at(&tx_map_path, 0), k);
            vec_visit(s, &at(&tx_map_path, 1), v, TX_ROW_STRIDE, allocations, |s, r, row| {
                // 0x3d3bcc0: clock at +0, 5-arm cached Tx enum at +0x10.
                s.clock(&at(r, 0), row, 0);
                cached_tx_hash(s, &at(r, 1), &row[TX_ENUM_OFF..TX_ENUM_OFF + TX_ENUM_LEN])
            })
        },
    )?;
    sink.qword(&at(&p0, 1), q, QUEUE_TX_GROUP + 0x20);

    // [1] +0x3a0 (0x46f4560): qword +0x08 (0x14199b0), then qword +0x00 (0x141b3c0).
    let p1 = at(path, 1);
    sink.qword(&at(&p1, 0), q, QUEUE_PAIR + 0x8);
    sink.qword(&at(&p1, 1), q, QUEUE_PAIR);

    // [2] +0x000 (0x45141f0): niche Option<SealedHeader>, dword tag 2 is None.
    let p2 = at(path, 2);
    let tag = u32::from_le_bytes(q[..4].try_into().unwrap());
    if tag == SEALED_OPT_NONE_TAG {
        sink.put(&at(&p2, 1), &0u64.to_le_bytes());
    } else {
        sealed_header(sink, &at(&p2, 0), &q[..SEALED_HEADER_LEN])?;
        sink.put(&at(&p2, 1), &1u64.to_le_bytes());
    }
    Some(())
}

/// `0x141bed0` -> `0x141a8c0`: `Bytes` (`ptr` +8, `len` +0x10), writes LE64
/// length followed by the raw bytes (no UTF-8 restriction).
fn raw_bytes(sink: &mut Sink, path: &[u64], b: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let len = usize::try_from(word(b, 0x10)).ok()?;
    let data: &[u8] = if len == 0 {
        &[]
    } else {
        let id = word(b, 0x8);
        if id == 0 {
            return None;
        }
        allocations.get(&id)?.get(..len)?
    };
    sink.put(path, &b[0x10..0x18]);
    sink.put(path, data);
    Some(())
}

/// `0x37bed40`: 6-lane `0xc0`-byte event record shared by `[6]` and `[12]`.
fn event_record(sink: &mut Sink, path: &[u64], row: &[u8], allocations: Allocs<'_>) -> Option<()> {
    sink.qword(&at(path, 0), row, 0x20);
    sink.put(&at(path, 1), &row[0x80..0x80 + 20]);
    sink.put(&at(path, 2), &row[0x94..0x94 + 20]);
    sink.put(&at(path, 3), &row[..32]);
    sink.put(&at(path, 4), &row[0xa8..0xa8 + 20]);

    // [5] +0x28 (0x4514b70): Option<0x58B>, qword [rdi] == 0 is None.
    let p5 = at(path, 5);
    let opt = &row[EVENT_OPT_OFF..EVENT_OPT_OFF + EVENT_OPT_LEN];
    if word(opt, 0) == 0 {
        sink.put(&at(&p5, 1), &0u64.to_le_bytes());
    } else {
        // 0x44fe2f0: 5 lanes (+0x20 32B, +0x50 4B, +0x40 8B, +0x48 8B, +0x00 Bytes).
        let payload = at(&p5, 0);
        sink.put(&at(&payload, 0), &opt[0x20..0x40]);
        sink.put(&at(&payload, 1), &opt[0x50..0x54]);
        sink.qword(&at(&payload, 2), opt, 0x40);
        sink.qword(&at(&payload, 3), opt, 0x48);
        raw_bytes(sink, &at(&payload, 4), opt, allocations)?;
        sink.put(&at(&p5, 1), &1u64.to_le_bytes());
    }
    Some(())
}

/// `0x57b9c00`: `VecDeque<0xc0B>` (`cap +0`, `ptr +8`, `head +0x10`, `len +0x18`).
fn event_deque(sink: &mut Sink, path: &[u64], field: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let (cap, id, head, len) = (
        word(field, 0),
        word(field, 8),
        word(field, 0x10),
        word(field, 0x18),
    );
    if len != 0 {
        if id == 0 || len > cap || head >= cap.checked_mul(2)? {
            return None;
        }
        let bytes = usize::try_from(cap).ok()?.checked_mul(EVENT_STRIDE)?;
        let buffer = allocations.get(&id)?.get(..bytes)?;
        let s = ring_slices(0, cap, head, len, EVENT_STRIDE as u64);
        let first = buffer.get(s.first_start as usize..s.first_end as usize)?;
        let second = buffer.get(s.second_start as usize..s.second_end as usize)?;
        let elem_path = at(path, 0);
        for row in first
            .chunks_exact(EVENT_STRIDE)
            .chain(second.chunks_exact(EVENT_STRIDE))
        {
            event_record(sink, &elem_path, row, allocations)?;
        }
    }
    sink.put(&at(path, 1), &field[0x18..0x20]);
    Some(())
}

/// `0x53306b0`: `BTreeSet<(u8, u64)>` (`root +0`, `height +8`, `len +0x10`).
struct PairSetWalk<'a, 's> {
    nodes: Allocs<'a>,
    visited_nodes: BTreeSet<u64>,
    seen_keys: BTreeSet<(u8, u64)>,
    count: usize,
    elem_path: Vec<u64>,
    sink: &'s mut Sink,
}

impl PairSetWalk<'_, '_> {
    fn visit(&mut self, id: u64, height: u64, parent: u64, edge: usize) -> Option<()> {
        if id == 0 || !self.visited_nodes.insert(id) {
            return None;
        }
        let bytes = *self.nodes.get(&id)?;
        bytes.get(..PAIR_SET_EDGES)?;
        let half = |off| u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap()) as usize;
        let len = half(PAIR_SET_LEN);
        if !(1..=11).contains(&len)
            || word(bytes, PAIR_SET_PARENT) != parent
            || (parent != 0 && half(PAIR_SET_PARENT_IDX) != edge)
        {
            return None;
        }
        if height > 0 {
            bytes.get(..PAIR_SET_EDGES + (len + 1) * 8)?;
        }
        for i in 0..=len {
            if height > 0 {
                let next = word(bytes, PAIR_SET_EDGES + i * 8);
                self.visit(next, height - 1, id, i)?;
            }
            if i < len {
                let off = i * PAIR_SET_KEY_STRIDE;
                let key = (bytes[off], word(bytes, off + 8));
                if self.seen_keys.len() == self.count || !self.seen_keys.insert(key) {
                    return None;
                }
                // 0x586a0b0: [0] byte at +0, [1] qword at +8 (bytes +1..+8 unread).
                self.sink.put(&at(&self.elem_path, 0), &bytes[off..off + 1]);
                self.sink.qword(&at(&self.elem_path, 1), bytes, off + 8);
            }
        }
        Some(())
    }
}

fn pair_set(sink: &mut Sink, path: &[u64], field: &[u8], allocations: Allocs<'_>) -> Option<()> {
    let count = usize::try_from(word(field, 0x10)).ok()?;
    if count != 0 {
        let height = word(field, 8);
        if height > u64::from(count.ilog2()) || count > allocations.len().saturating_mul(11) {
            return None;
        }
        let mut walk = PairSetWalk {
            nodes: allocations,
            visited_nodes: BTreeSet::new(),
            seen_keys: BTreeSet::new(),
            count,
            elem_path: at(path, 0),
            sink,
        };
        walk.visit(word(field, 0), height, 0, 0)?;
        if walk.seen_keys.len() != count {
            return None;
        }
    }
    sink.put(&at(path, 1), &field[0x10..0x18]);
    Some(())
}

pub(super) fn subtree(field: &[u8], allocations: Allocs<'_>) -> Option<ReductionNode> {
    assert_eq!(field.len(), HYPER_EVM_LEN);
    let mut sink = Sink::default();

    state(&mut sink, &[0], &field[STATE..STATE + STATE_LEN], allocations)?;
    sealed_header(
        &mut sink,
        &[1],
        &field[LATEST_BLOCK..LATEST_BLOCK + SEALED_HEADER_LEN],
    )?;
    for (idx, off) in QUEUES {
        block_queue(&mut sink, &[idx], &field[off..off + QUEUE_LEN], allocations)?;
    }
    for (idx, off) in BOOLS {
        flag(&mut sink, &[idx], field[off])?;
    }
    vec_visit(
        &mut sink,
        &[5],
        &field[PAIR_VEC..PAIR_VEC + 24],
        PAIR_VEC_STRIDE,
        allocations,
        |s, p, row| {
            // 0x37c2a20: [0] 32B at +0, [1] 20B Address at +0x20.
            s.put(&at(p, 0), &row[..32]);
            s.put(&at(p, 1), &row[0x20..0x20 + 20]);
            Some(())
        },
    )?;
    vec_visit(
        &mut sink,
        &[6],
        &field[EVENT_VEC..EVENT_VEC + 24],
        EVENT_STRIDE,
        allocations,
        |s, p, row| event_record(s, p, row, allocations),
    )?;
    pair_set(&mut sink, &[8], &field[PAIR_SET..PAIR_SET + 24], allocations)?;
    map(
        &mut sink,
        &[9],
        &field[WEI_MAP_OFF..WEI_MAP_OFF + 32],
        &WEI_MAP,
        allocations,
        |s, k, v| {
            s.put(&[9, 0], k);
            s.unit(&[9, 1], v, 0);
            Some(())
        },
    )?;
    sink.put(&[11], &field[HASH32..HASH32 + 32]);
    event_deque(&mut sink, &[12], &field[EVENT_DEQUE..EVENT_DEQUE + 32], allocations)?;

    // [13] +0x1eb8 (0x4d3ebe0): Option<u64>, low dword tag 0 or 1.
    let opt = &field[OPT_WORD..OPT_WORD + 16];
    let tag = u32::from_le_bytes(opt[..4].try_into().unwrap());
    if tag > 1 {
        return None;
    }
    sink.tagged(&[13], tag == 1, |s, p| s.qword(p, opt, 8));

    Some(ReductionNode::Nested(branch(&sink.finish(), 0)))
}

pub(super) fn rows(image: &[u8], allocations: Allocs<'_>) -> Option<ReductionRow> {
    let value = subtree(&image[HYPER_EVM..HYPER_EVM + HYPER_EVM_LEN], allocations)?;
    Some(ReductionRow { index: SLOT, value })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn uninitialized_sealed_header_returns_none() {
        let field = vec![0u8; HYPER_EVM_LEN];
        assert_eq!(subtree(&field, &BTreeMap::new()), None);
    }

    #[test]
    fn sealed_empty_field_produces_fifteen_children() {
        let mut field = vec![0u8; HYPER_EVM_LEN];
        field[LATEST_BLOCK + SEALED_STATE_OFF..LATEST_BLOCK + SEALED_STATE_OFF + 8]
            .copy_from_slice(&SEALED_STATE_READY.to_le_bytes());
        for (_, off) in QUEUES {
            field[off..off + 4].copy_from_slice(&SEALED_OPT_NONE_TAG.to_le_bytes());
        }
        let ReductionNode::Nested(rows) = subtree(&field, &BTreeMap::new()).unwrap() else {
            panic!("hyper_evm is a branch");
        };
        assert_eq!(rows.len(), 15);
        assert!(rows.iter().enumerate().all(|(i, r)| r.index == i as u64));
    }

    #[test]
    fn cached_tx_hash_rejects_bad_tag_and_nonzero_state() {
        let mut tx = vec![0u8; TX_ENUM_LEN];
        for (tag, &off) in TX_CACHE_OFFSETS.iter().enumerate() {
            tx.fill(0);
            tx[..8].copy_from_slice(&(tag as u64).to_le_bytes());
            tx[off..off + 32].fill(0x10 + tag as u8);
            let mut sink = Sink::default();
            assert!(cached_tx_hash(&mut sink, &[0], &tx).is_some());
            // Nonzero state dword means OnceLock uninitialized -> None.
            tx[off + 0x20..off + 0x24].copy_from_slice(&1u32.to_le_bytes());
            assert!(cached_tx_hash(&mut Sink::default(), &[0], &tx).is_none());
        }
        tx.fill(0);
        tx[..8].copy_from_slice(&5u64.to_le_bytes());
        assert!(cached_tx_hash(&mut Sink::default(), &[0], &tx).is_none());
    }
}
