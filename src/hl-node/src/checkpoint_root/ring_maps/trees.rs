//! Alternate map traversal at 0x5133940, 0x5133d90, 0x51356d0
//! and 0x37ca6c0. Node images contain separate key and value arrays.
use super::word;
use std::collections::{BTreeMap, BTreeSet};

struct Layout {
    parent: usize,
    keys: usize,
    values: usize,
    width: usize,
    count: usize,
    edges: usize,
}

impl Layout {
    fn for_stride(stride: usize) -> Option<Self> {
        // The ring stride identifies the map family, not the layout
        // of an individual tree pair. Even the parent location varies.
        let (parent, keys, values, width, count, edges) = match stride {
            32 => (0, 0x60, 8, 8, 0x13e, 0x140),
            48 => (0, 0x110, 8, 24, 0x1ee, 0x1f0),
            56 => (0x160, 0x168, 0, 32, 0x246, 0x248),
            41 => (0, 8, 0xe8, 21, 0xe6, 0x1d0),
            // Locus vlt follower map, iterator 0x37c2a90.
            72 => (0x210, 0x218, 0, 48, 0x2f6, 0x2f8),
            // Locus vlt, iterator 0x37c7f00.
            208 => (0, 0x7f0, 8, 0xb8, 0x8ce, 0x8d0),
            // Locus blp Address map at +0x88, iterator 0x37c8120.
            80 => (0, 0x270, 8, 56, 0x34e, 0x350),
            // Locus blp qword-keyed maps: in blp +0x88 values, iterator
            // 0x37c9030; at blp +0x58, iterator 0x37ccd60.
            40 => (0x160, 0x168, 0, 32, 0x1c2, 0x1c8),
            184 => (0x790, 0x798, 0, 176, 0x7f2, 0x7f8),
            _ => return None,
        };
        Some(Self::from_slots((
            parent, keys, values, width, count, edges,
        )))
    }

    fn from_slots((parent, keys, values, width, count, edges): Slots) -> Self {
        Self {
            parent,
            keys,
            values,
            width,
            count,
            edges,
        }
    }
}

/// Node offsets read by one tree iterator: parent, keys, values, value
/// width, length and edges. Used where the ring stride does not identify
/// the layout (Locus `ftr`).
pub(in crate::checkpoint_root) type Slots = (usize, usize, usize, usize, usize, usize);

struct Walk<'a, 's, F> {
    layout: Layout,
    key: usize,
    nodes: &'a BTreeMap<u64, &'a [u8]>,
    seen: &'s mut BTreeSet<u64>,
    remaining: usize,
    append: F,
}

impl<'a, F: FnMut(&'a [u8], &'a [u8]) -> Option<()>> Walk<'a, '_, F> {
    fn visit(&mut self, id: u64, height: u64, parent: u64, edge: usize) -> Option<()> {
        if id == 0 || !self.seen.insert(id) {
            return None;
        }
        let b = *self.nodes.get(&id)?;
        let count = self.layout.count;
        b.get(..self.layout.edges)?;
        let half = |at| u16::from_le_bytes(b[at..at + 2].try_into().unwrap()) as usize;
        let len = half(count);
        if !(1..=11).contains(&len)
            || word(b, self.layout.parent) != parent
            || (parent != 0 && half(count - 2) != edge)
        {
            return None;
        }
        self.remaining = self.remaining.checked_sub(len)?;
        if height != 0 {
            b.get(..self.layout.edges + (len + 1) * 8)?;
        }
        // Equivalent to descending the left edge, returning each
        // separator upon ascent, then descending its right edge.
        for i in 0..=len {
            if height != 0 {
                let next = word(b, self.layout.edges + i * 8);
                self.visit(next, height - 1, id, i)?;
            }
            if i < len {
                let k = self.layout.keys + i * self.key;
                let v = self.layout.values + i * self.layout.width;
                (self.append)(b.get(k..k + self.key)?, b.get(v..v + self.layout.width)?)?;
            }
        }
        Some(())
    }
}

pub(super) fn visit<'a>(
    field: &[u8],
    stride: usize,
    key: usize,
    nodes: &'a BTreeMap<u64, &'a [u8]>,
    append: impl FnMut(&'a [u8], &'a [u8]) -> Option<()>,
) -> Option<()> {
    visit_layout(
        &field[8..],
        Layout::for_stride(stride)?,
        key,
        nodes,
        &mut BTreeSet::new(),
        append,
    )
}

pub(super) fn visit_slots<'a>(
    field: &[u8],
    slots: Slots,
    key: usize,
    nodes: &'a BTreeMap<u64, &'a [u8]>,
    append: impl FnMut(&'a [u8], &'a [u8]) -> Option<()>,
) -> Option<()> {
    owned(&field[8..], slots, key, nodes, &mut BTreeSet::new(), append)
}

// Tracker trees share ownership with the surrounding ring and string
// allocations. The three header words start at the root pointer.
pub(in crate::checkpoint_root) fn owned<'a>(
    header: &[u8],
    slots: Slots,
    key: usize,
    nodes: &'a BTreeMap<u64, &'a [u8]>,
    seen: &mut BTreeSet<u64>,
    append: impl FnMut(&'a [u8], &'a [u8]) -> Option<()>,
) -> Option<()> {
    visit_layout(header, Layout::from_slots(slots), key, nodes, seen, append)
}

fn visit_layout<'a>(
    field: &[u8],
    layout: Layout,
    key: usize,
    nodes: &'a BTreeMap<u64, &'a [u8]>,
    seen: &mut BTreeSet<u64>,
    append: impl FnMut(&'a [u8], &'a [u8]) -> Option<()>,
) -> Option<()> {
    let count = usize::try_from(word(field, 16)).ok()?;
    let height = word(field, 8);
    // Recursion is limited by the minimum size of an accepted
    // complete tree. Skip impossible counts before visiting any node.
    if count == 0 || count > nodes.len().saturating_mul(11) || height > u64::from(count.ilog2()) {
        return None;
    }
    let mut walk = Walk {
        layout,
        key,
        nodes,
        seen,
        remaining: count,
        append,
    };
    walk.visit(word(field, 0), height, 0, 0)?;
    (walk.remaining == 0).then_some(())
}
