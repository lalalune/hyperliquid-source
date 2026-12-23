//! Raw root subtree of one #115 hash-signature tracker (capture slots 56 and 57).
//!
//! The tracker visitors `0x5ad0690` (slot 56, compact image `+0x3d98`) and
//! `0x5ad07c0` (slot 57, `+0x3e50`) send six fields of the 0xb8-byte tracker
//! through the six-group runner `0x4e1ab10`. Every collection element is
//! visited into the same child, so the fields of all elements of a collection
//! accumulate in shared leaves. A child that was never created is skipped by
//! the reducer `0x141a250` and later rows keep their original index. Evidence:
//! `research/work-items/RE-009-node115-hash-signature-tracker-root`.
use super::{ReductionNode, ReductionRow, blake3_hash};

/// 72-byte signature visited by `0x153e250`: two 32-byte words and one byte.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub v: u8,
}

/// 64-byte signature set visited by `0x534b6f0`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SignatureSet {
    /// Map at `+0x00` (`0x4d9dbc0`): 32-byte key, 0x68-byte entries.
    pub keyed: Vec<([u8; 32], Signature)>,
    /// Map at `+0x20` (`0x4da35e0`): 20-byte address key, 0x60-byte entries.
    pub by_address: Vec<([u8; 20], Signature)>,
}

/// Tag byte at record `+0x20` read by `0x532e3b0` / `0x532e4f0`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecordState {
    /// Tag 0: the 32-byte value at `+0x21`, then discriminant 0.
    Digest([u8; 32]),
    /// Tag 1: discriminant 1 only.
    Unresolved,
}

/// 72-byte per-height record (`0x534b8a0` / `0x534ba80`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeightRecord {
    pub state: RecordState,
    /// Map at `+0x00`: 32-byte key to signature set, 0x60-byte entries.
    pub votes: Vec<([u8; 32], SignatureSet)>,
}

/// 0x68-byte `qrs` element (`0x5abab20` / `0x5abac80`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumRecord {
    pub height: u64,
    /// `+0x48`.
    pub digest: [u8; 32],
    /// Address map at `+0x08`.
    pub first: Vec<([u8; 20], Signature)>,
    /// Address map at `+0x28`.
    pub second: Vec<([u8; 20], Signature)>,
}

/// 12-byte, 4-aligned time value read by `0x141b1e0`: a packed date word
/// (year in bits 13 and up, ordinal day in bits 4..=12, bits 0..=3 unread),
/// the second of the day and a fraction that is copied unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackedDateTime {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

impl PackedDateTime {
    /// Little-endian signed seconds since 1970-01-01 followed by the fraction.
    pub fn leaf_bytes(&self) -> [u8; 12] {
        let year = self.date >> 13;
        let ordinal = (self.date >> 4) & 0x1ff;
        let mut y = i64::from(year) - 1;
        let mut days = 0i64;
        if year <= 0 {
            let cycles = (1 - i64::from(year)) / 400 + 1;
            y += cycles * 400;
            days -= cycles * 146_097;
        }
        let hundreds = y / 100;
        days += i64::from(ordinal) + ((y * 1461) >> 2) - hundreds + (hundreds >> 2) - 719_163;
        let mut out = [0; 12];
        out[..8].copy_from_slice(&(days * 86_400 + i64::from(self.secs)).to_le_bytes());
        out[8..].copy_from_slice(&self.frac.to_le_bytes());
        out
    }
}

/// Fields of one tracker in the order `0x5ad0690` / `0x5ad07c0` visit them.
/// Collections are given in the order the native iterator yields them.
#[derive(Clone, Debug, PartialEq)]
pub struct SignatureTrackerRootInput {
    /// Inner tracker `+0x00`: string at `+0x00`.
    pub name: Vec<u8>,
    /// Inner tracker `+0x38`: two raw eight-byte floats (and a zero-width field).
    pub hsc_bits: [u64; 2],
    /// Inner tracker `+0x18`: height map, 0x50-byte entries.
    pub heights: Vec<(u64, HeightRecord)>,
    /// `+0x48`: vector of 0x68-byte records.
    pub quorum_records: Vec<QuorumRecord>,
    /// `+0x80`.
    pub highest_quorum_height: u64,
    /// `+0x60`: height to time map, 0x18-byte entries.
    pub height_times: Vec<(u64, PackedDateTime)>,
    /// `+0x88`: raw eight-byte float.
    pub adu_bits: u64,
    /// `+0x90`: byte copied unchanged.
    pub h_flag: u8,
    /// `+0x91` tag (1 = present), 32-byte value at `+0x92`.
    pub h_digest: Option<[u8; 32]>,
}

/// Word 0 of a tracker map field whose entries live in the tree arm.
pub const NATIVE_MAP_TREE_TAG: u64 = 1 << 63;

/// Physical layout of one tracker map field. The twelve map visitors bound on
/// the mapped paths of root slots 32, 56 and 57 read the same four words: the
/// ring capacity (or [`NATIVE_MAP_TREE_TAG`]), the buffer pointer (or tree
/// root), the head (or tree height) and the entry count. Their ring arms were
/// emulated on the target bytes. The 0xf0-byte key of the slot 32 record map
/// is not mapped and may hold more map visitors. Evidence:
/// `research/work-items/RE-009-node115-tracker-map-traversal`.
#[derive(Clone, Copy, Debug)]
pub enum NativeMap<'a, E> {
    /// Ring arm: every backing slot (`slots.len()` is the capacity word),
    /// the head word and the count word.
    Ring { slots: &'a [E], head: u64, len: u64 },
    /// Tree arm: entries in the order the map's tree iterator yields them,
    /// which is in-order node order (edge 0 subtree, entry 0, edge 1 subtree,
    /// and so on) for all tracker tree iterators. That is ascending key order
    /// only if the map keeps the search-tree invariant.
    Tree(&'a [E]),
}

/// Backing slots a map visitor reads from a ring arm, in visit order. The head
/// is reduced by the capacity at most once; the first span runs to the end of
/// the backing and the second restarts at slot 0. `None` where the native spans
/// would leave the backing or repeat a slot: a count above the capacity, or a
/// head still beyond the capacity after the one reduction. An empty map reads
/// nothing and ignores the head.
pub fn ring_visit_indices(capacity: usize, head: u64, len: u64) -> Option<Vec<usize>> {
    if len == 0 {
        return Some(Vec::new());
    }
    let capacity = u64::try_from(capacity).ok()?;
    if len > capacity {
        return None;
    }
    let first = if head >= capacity {
        head - capacity
    } else {
        head
    };
    if first > capacity {
        return None;
    }
    let start = if first == capacity { 0 } else { first };
    let tail = capacity - start;
    (0..len)
        .map(|i| {
            let idx = if i < tail { start + i } else { i - tail };
            usize::try_from(idx).ok()
        })
        .collect()
}

impl<E: Clone> NativeMap<'_, E> {
    /// Entries in the order the visitor hands them to its collector runner.
    pub fn visit_order(&self) -> Option<Vec<E>> {
        match *self {
            NativeMap::Tree(entries) => Some(entries.to_vec()),
            NativeMap::Ring { slots, head, len } => Some(
                ring_visit_indices(slots.len(), head, len)?
                    .into_iter()
                    .map(|index| slots[index].clone())
                    .collect(),
            ),
        }
    }
}

/// Native collector child: absent, leaf bytes or branch. Shared with the
/// slot 32 `vtg` subtree in [`super::vtg_tracker`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Node {
    Absent,
    Leaf(Vec<u8>),
    Branch(Vec<Node>),
}

impl Node {
    pub(super) fn branch(children: usize) -> Self {
        Node::Branch((0..children).map(|_| Node::Absent).collect())
    }

    fn children(&mut self) -> &mut Vec<Node> {
        match self {
            Node::Branch(children) => children,
            _ => unreachable!("collector child is not a branch"),
        }
    }

    pub(super) fn sub(&mut self, index: usize, children: usize) -> &mut Node {
        let slot = &mut self.children()[index];
        if matches!(slot, Node::Absent) {
            *slot = Node::branch(children);
        }
        slot
    }

    pub(super) fn put(&mut self, index: usize, bytes: &[u8]) {
        let slot = &mut self.children()[index];
        if matches!(slot, Node::Absent) {
            *slot = Node::Leaf(Vec::new());
        }
        match slot {
            Node::Leaf(buffer) => buffer.extend_from_slice(bytes),
            _ => unreachable!("collector child is not a leaf"),
        }
    }

    pub(super) fn reduce(self) -> Option<ReductionNode> {
        match self {
            Node::Absent => None,
            Node::Leaf(bytes) => Some(ReductionNode::Leaf(blake3_hash(&bytes))),
            Node::Branch(children) => Some(ReductionNode::Nested(
                children
                    .into_iter()
                    .enumerate()
                    .filter_map(|(index, child)| {
                        child.reduce().map(|value| ReductionRow {
                            index: index as u64,
                            value,
                        })
                    })
                    .collect(),
            )),
        }
    }
}

pub(super) fn count(len: usize) -> [u8; 8] {
    (len as u64).to_le_bytes()
}

fn signature(node: &mut Node, value: &Signature) {
    node.put(0, &value.r);
    node.put(1, &value.s);
    node.put(2, &[value.v]);
}

fn signature_map<const N: usize>(node: &mut Node, entries: &[([u8; N], Signature)]) {
    for (key, _) in entries {
        node.put(0, key);
    }
    for (_, value) in entries {
        signature(node.sub(1, 3), value);
    }
    node.put(2, &count(entries.len()));
}

/// Build the six-child tracker node and reduce it to rows.
pub fn reduce_signature_tracker(input: &SignatureTrackerRootInput) -> ReductionNode {
    let mut root = Node::branch(6);
    let raw = root.sub(0, 3);
    raw.put(0, &count(input.name.len()));
    raw.put(0, &input.name);
    let hsc = raw.sub(1, 3);
    hsc.put(0, &input.hsc_bits[0].to_le_bytes());
    hsc.put(1, &input.hsc_bits[1].to_le_bytes());
    hsc.put(2, &[]);
    let heights = raw.sub(2, 3);
    for (height, _) in &input.heights {
        heights.put(0, &height.to_le_bytes());
    }
    for (_, record) in &input.heights {
        let node = heights.sub(1, 2);
        let state = node.sub(0, 2);
        match &record.state {
            RecordState::Digest(digest) => {
                state.put(0, digest);
                state.put(1, &0u64.to_le_bytes());
            }
            RecordState::Unresolved => state.put(1, &1u64.to_le_bytes()),
        }
        let votes = node.sub(1, 3);
        for (key, _) in &record.votes {
            votes.put(0, key);
        }
        for (_, set) in &record.votes {
            let sets = votes.sub(1, 2);
            signature_map(sets.sub(0, 3), &set.keyed);
            signature_map(sets.sub(1, 3), &set.by_address);
        }
        votes.put(2, &count(record.votes.len()));
    }
    heights.put(2, &count(input.heights.len()));
    let qrs = root.sub(1, 2);
    for record in &input.quorum_records {
        let node = qrs.sub(0, 2);
        node.put(0, &record.height.to_le_bytes());
        let quorum = node.sub(1, 3);
        quorum.put(0, &record.digest);
        signature_map(quorum.sub(1, 3), &record.first);
        signature_map(quorum.sub(2, 3), &record.second);
    }
    qrs.put(1, &count(input.quorum_records.len()));
    root.put(2, &input.highest_quorum_height.to_le_bytes());
    let htm = root.sub(3, 3);
    for (height, _) in &input.height_times {
        htm.put(0, &height.to_le_bytes());
    }
    for (_, time) in &input.height_times {
        htm.sub(1, 1).put(0, &time.leaf_bytes());
    }
    htm.put(2, &count(input.height_times.len()));
    root.put(4, &input.adu_bits.to_le_bytes());
    let h = root.sub(5, 2);
    h.put(0, &[input.h_flag]);
    let option = h.sub(1, 2);
    match &input.h_digest {
        Some(digest) => {
            option.put(0, digest);
            option.put(1, &1u64.to_le_bytes());
        }
        None => option.put(1, &0u64.to_le_bytes()),
    }
    root.reduce().expect("tracker node is always created")
}
