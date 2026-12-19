//! Locus child 7 `uaR` at Locus +0x9f8: descriptor 0x6479470, visitor
//! 0x3c52840, packet RE-009-i11359-compact-locus-uar. The field is the
//! ring-or-tree Address map already read by `ring_maps::project`, with
//! 48-byte rows whose value at +0x18 is a B-tree set of 16-byte enum
//! records (tag qword at +0, payload qword at +8).
use super::{Stream, group, ring_maps};
use node115_abci::abci_hash::ReductionNode;
use std::collections::{BTreeMap, BTreeSet};

/// Offset of `uaR` from the Locus base (captures.tsv row 0.7).
pub(super) const UAR: usize = 0x9f8;
/// Map rows: 20-byte Address key, set value at +0x18 (0x3c52840).
const ROW: usize = 0x30;
/// Set node (0x4510ac0): elements at 16*i, parent +0xb0, parent edge
/// +0xb8, length +0xba, edges from +0xc0.
const PARENT: usize = 0xb0;
const PARENT_EDGE: usize = 0xb8;
const LEN: usize = 0xba;
const EDGES: usize = 0xc0;
const ELEMENT: usize = 16;
/// Jump table 0x7b1cac in 0x3b82f10 has seven arms. Tags 0-3 carry a
/// qword payload in the child of the same index; every tag goes to child 4.
const PAYLOAD_TAGS: u64 = 4;
const TAGS: u64 = 7;

fn word(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn half(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize)
}

/// Shared destinations of every user's set: the enum branch (child 0) and
/// the per-user count stream (child 1).
struct Columns {
    payloads: [Stream; PAYLOAD_TAGS as usize],
    tags: Stream,
    counts: Stream,
}

struct Set<'a, 'c> {
    nodes: &'a BTreeMap<u64, &'a [u8]>,
    visited: &'c mut BTreeSet<u64>,
    columns: &'c mut Columns,
    /// Local admission only: distinct (tag, payload) records per user.
    seen: BTreeSet<(u64, u64)>,
    remaining: usize,
}

impl Set<'_, '_> {
    fn element(&mut self, e: &[u8]) -> Option<()> {
        let tag = word(e, 0)?;
        if tag >= TAGS {
            return None;
        }
        // Unit variants do not read the payload word.
        let payload = if tag < PAYLOAD_TAGS { word(e, 8)? } else { 0 };
        if !self.seen.insert((tag, payload)) {
            return None;
        }
        if tag < PAYLOAD_TAGS {
            self.columns.payloads[tag as usize].append(&e[8..16]);
        }
        self.columns.tags.word(tag);
        Some(())
    }

    fn visit(&mut self, id: u64, height: u64, parent: u64, edge: usize) -> Option<()> {
        if id == 0 || !self.visited.insert(id) {
            return None;
        }
        let b = *self.nodes.get(&id)?;
        let len = half(b, LEN)?;
        if !(1..=11).contains(&len)
            || word(b, PARENT)? != parent
            || (parent != 0 && half(b, PARENT_EDGE)? != edge)
        {
            return None;
        }
        self.remaining = self.remaining.checked_sub(len)?;
        // Left descent, the separator on ascent, then its right edge.
        for i in 0..=len {
            if height != 0 {
                self.visit(word(b, EDGES + 8 * i)?, height - 1, id, i)?;
            }
            if i < len {
                self.element(b.get(ELEMENT * i..ELEMENT * (i + 1))?)?;
            }
        }
        Some(())
    }
}

/// One user's set (root, height, length). The length qword is appended to
/// the count stream whether or not the set is empty; an empty set does not
/// read its root.
fn user_set(
    value: &[u8],
    nodes: &BTreeMap<u64, &[u8]>,
    visited: &mut BTreeSet<u64>,
    columns: &mut Columns,
) -> Option<()> {
    let count = usize::try_from(word(value, 16)?).ok()?;
    if count != 0 {
        let height = word(value, 8)?;
        if count > nodes.len().saturating_mul(11) || height > u64::from(count.ilog2()) {
            return None;
        }
        let mut set = Set {
            nodes,
            visited,
            columns,
            seen: BTreeSet::new(),
            remaining: count,
        };
        set.visit(word(value, 0)?, height, 0, 0)?;
        if set.remaining != 0 {
            return None;
        }
    }
    columns.counts.append(&value[16..24]);
    Some(())
}

/// The `uaR` child: [0] Address stream, [1] values, [2] user count.
/// Values are [0] the enum branch (absent if no user has a record) and
/// [1] the per-user count stream.
pub(super) fn subtree(field: &[u8], allocations: &BTreeMap<u64, &[u8]>) -> Option<ReductionNode> {
    let row = ring_maps::project(7, field, ROW, allocations, |values| {
        let mut columns = Columns {
            payloads: std::array::from_fn(|_| Stream::new()),
            tags: Stream::new(),
            counts: Stream::new(),
        };
        let mut visited = BTreeSet::new();
        for value in values {
            user_set(value, allocations, &mut visited, &mut columns)?;
        }
        let Columns {
            payloads,
            tags,
            counts,
        } = columns;
        let enums = tags
            .finish()
            .map(|tags| group(payloads.into_iter().map(Stream::finish).chain([Some(tags)])));
        Some(group([enums, counts.finish()]))
    })?;
    Some(row.value)
}
