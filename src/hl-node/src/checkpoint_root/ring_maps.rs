//! Ordered Address maps, using native ring spans or separate tree columns.
pub(super) mod trees;
use node115_abci::abci_hash::{Blake3Hasher, ReductionNode, ReductionRow, blake3_hash};
use node115_rmp_ring_slices::ring_slices;
use std::{
    collections::{BTreeMap, BTreeSet},
    iter::Chain,
    slice::ChunksExact,
};

type Values<'a> = std::vec::IntoIter<&'a [u8]>;
type Ring<'a> = Chain<ChunksExact<'a, u8>, ChunksExact<'a, u8>>;

fn word(field: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(field[at..at + 8].try_into().unwrap())
}

fn ring<'a>(
    field: &[u8],
    stride: usize,
    allocations: &'a BTreeMap<u64, &[u8]>,
) -> Option<Ring<'a>> {
    let (capacity, id, head, len) = (
        word(field, 0),
        word(field, 8),
        word(field, 16),
        word(field, 24),
    );
    if capacity == 1 << 63 || id == 0 || len > capacity || head >= capacity.checked_mul(2)? {
        return None;
    }
    // Require the whole backing store before visiting either span. The
    // checked size and head bounds rule out wrapping byte offsets.
    let bytes = usize::try_from(capacity).ok()?.checked_mul(stride)?;
    let buffer = allocations.get(&id)?.get(..bytes)?;
    let s = ring_slices(0, capacity, head, len, stride as u64);
    let first = buffer.get(s.first_start as usize..s.first_end as usize)?;
    let second = buffer.get(s.second_start as usize..s.second_end as usize)?;
    Some(
        first
            .chunks_exact(stride)
            .chain(second.chunks_exact(stride)),
    )
}

fn row(index: u64, value: ReductionNode) -> ReductionRow {
    ReductionRow { index, value }
}

pub(super) fn project<'a>(
    index: u64,
    field: &[u8],
    stride: usize,
    allocations: &'a BTreeMap<u64, &[u8]>,
    values: impl FnOnce(Values<'a>) -> Option<ReductionNode>,
) -> Option<ReductionRow> {
    let mut children = Vec::with_capacity(3);
    if word(field, 24) != 0 {
        let mut keys = Blake3Hasher::new();
        let mut ordered = Vec::new();
        entries(field, stride, allocations, |key, value| {
            keys.update(key);
            ordered.push(value);
            Some(())
        })?;
        children.push(row(0, ReductionNode::Leaf(keys.finalize())));
        children.push(row(1, values(ordered.into_iter())?));
    }
    children.push(row(2, ReductionNode::Leaf(blake3_hash(&field[24..32]))));
    Some(row(index, ReductionNode::Nested(children)))
}

/// One map's (key, value) pairs in native visit order, ring spans or tree
/// columns. An empty map reads nothing. Used directly where several maps
/// share one destination node (a map nested in map values).
pub(super) fn entries<'a>(
    field: &[u8],
    stride: usize,
    allocations: &'a BTreeMap<u64, &[u8]>,
    append: impl FnMut(&'a [u8], &'a [u8]) -> Option<()>,
) -> Option<()> {
    keyed(field, stride, 20, allocations, append)
}

/// As `entries` for maps keyed by a qword: ring rows hold the key at +0
/// and the value at +8; tree nodes hold 8-byte key slots (Locus `blp`).
pub(super) fn word_entries<'a>(
    field: &[u8],
    stride: usize,
    allocations: &'a BTreeMap<u64, &[u8]>,
    append: impl FnMut(&'a [u8], &'a [u8]) -> Option<()>,
) -> Option<()> {
    keyed(field, stride, 8, allocations, append)
}

fn keyed<'a>(
    field: &[u8],
    stride: usize,
    key: usize,
    allocations: &'a BTreeMap<u64, &[u8]>,
    append: impl FnMut(&'a [u8], &'a [u8]) -> Option<()>,
) -> Option<()> {
    let offset = if stride == 41 { 20 } else { 24 };
    let offset = if key == 8 { 8 } else { offset };
    general(field, stride, key, offset, None, allocations, append)
}

/// As `entries` for a map whose ring value offset and tree node slots are
/// given by the caller from its visitor and iterator (Locus `ftr`).
pub(super) fn slot_entries<'a>(
    field: &[u8],
    stride: usize,
    key: usize,
    offset: usize,
    slots: trees::Slots,
    allocations: &'a BTreeMap<u64, &[u8]>,
    append: impl FnMut(&'a [u8], &'a [u8]) -> Option<()>,
) -> Option<()> {
    general(field, stride, key, offset, Some(slots), allocations, append)
}

fn general<'a>(
    field: &[u8],
    stride: usize,
    key: usize,
    offset: usize,
    slots: Option<trees::Slots>,
    allocations: &'a BTreeMap<u64, &[u8]>,
    mut append: impl FnMut(&'a [u8], &'a [u8]) -> Option<()>,
) -> Option<()> {
    if word(field, 24) == 0 {
        return Some(());
    }
    // Match the named map validators' uniqueness check without
    // using the key set to establish the raw stream order.
    let mut seen = BTreeSet::new();
    let mut unique = |key: &'a [u8], value: &'a [u8]| {
        if !seen.insert(key) {
            return None;
        }
        append(key, value)
    };
    if word(field, 0) == 1 << 63 {
        match slots {
            Some(slots) => trees::visit_slots(field, slots, key, allocations, unique),
            None => trees::visit(field, stride, key, allocations, unique),
        }
    } else {
        for item in ring(field, stride, allocations)? {
            unique(&item[..key], &item[offset..])?;
        }
        Some(())
    }
}

// #115 0x4da2e60. Each row appends a qword to the *same* quantity
// branch. Its no-write sibling occurs once even across both spans.
fn remaining(records: Values<'_>) -> Option<ReductionNode> {
    let mut amounts = Blake3Hasher::new();
    for item in records {
        amounts.update(&item[0..8]);
    }
    Some(ReductionNode::Nested(vec![
        row(0, ReductionNode::Leaf(amounts.finalize())),
        row(1, ReductionNode::Leaf(blake3_hash(&[]))),
    ]))
}

fn append_time(stream: &mut Blake3Hasher, value: &[u8]) {
    use node115_abci::abci_hash::signature_tracker::PackedDateTime;
    let time = PackedDateTime {
        date: i32::from_le_bytes(value[0..4].try_into().unwrap()),
        secs: u32::from_le_bytes(value[4..8].try_into().unwrap()),
        frac: u32::from_le_bytes(value[8..12].try_into().unwrap()),
    };
    stream.update(&time.leaf_bytes());
}

// #115 0x3d38b00 and 0x4513370. All rows append a presence qword,
// but the time child exists only if at least one date is present.
fn scheduled(records: Values<'_>) -> Option<ReductionNode> {
    let mut times = Blake3Hasher::new();
    let mut markers = Blake3Hasher::new();
    let mut counts = Blake3Hasher::new();
    let mut any = false;
    for item in records {
        let present = item[8..12] != [0; 4];
        if present {
            append_time(&mut times, &item[8..20]);
            any = true;
        }
        markers.update(&u64::from(present).to_le_bytes());
        counts.update(&item[0..8]);
    }
    let mut option = Vec::with_capacity(2);
    if any {
        option.push(row(0, ReductionNode::Leaf(times.finalize())));
    }
    option.push(row(1, ReductionNode::Leaf(markers.finalize())));
    Some(ReductionNode::Nested(vec![
        row(0, ReductionNode::Nested(option)),
        row(1, ReductionNode::Leaf(counts.finalize())),
    ]))
}

// #115 0x3d27bd0. The visitor emits the bool before the clock,
// which is the reverse of their order in memory.
fn user_state(records: Values<'_>) -> Option<ReductionNode> {
    let mut g = Blake3Hasher::new();
    let mut t = Blake3Hasher::new();
    let mut flags = Blake3Hasher::new();
    let mut times = Blake3Hasher::new();
    for item in records {
        if item[28] > 1 {
            return None;
        }
        g.update(&item[0..8]);
        t.update(&item[8..16]);
        flags.update(&item[28..29]);
        append_time(&mut times, &item[16..28]);
    }
    Some(ReductionNode::Nested(
        [g, t, flags, times]
            .into_iter()
            .enumerate()
            .map(|(i, stream)| row(i as u64, ReductionNode::Leaf(stream.finalize())))
            .collect(),
    ))
}

// #115 0x141b610 passes the stored byte length and buffer to 0x141a8c0.
// An empty name still visits the stream and contributes its length.
fn display_names(records: Values<'_>, allocations: &BTreeMap<u64, &[u8]>) -> Option<ReductionNode> {
    let mut stream = Blake3Hasher::new();
    for item in records {
        let len = usize::try_from(word(item, 16)).ok()?;
        stream.update(&item[16..24]);
        if len != 0 {
            let id = word(item, 8);
            if id == 0 {
                return None;
            }
            let bytes = allocations.get(&id)?.get(..len)?;
            std::str::from_utf8(bytes).ok()?;
            stream.update(bytes);
        }
    }
    Some(ReductionNode::Leaf(stream.finalize()))
}

// #115 0x4715460 stores one of three payload streams alongside
// a single tag stream. A missing variant leaves a gap in the indices.
fn links(records: Values<'_>) -> Option<ReductionNode> {
    let mut payloads: [Option<Blake3Hasher>; 3] = [None, None, None];
    let mut tags = Blake3Hasher::new();
    for item in records {
        let tag = item[0];
        payloads
            .get_mut(tag as usize)?
            .get_or_insert_with(Blake3Hasher::new)
            .update(&item[1..21]);
        tags.update(&u64::from(tag).to_le_bytes());
    }
    let mut parts = Vec::with_capacity(4);
    for (i, stream) in payloads.into_iter().enumerate() {
        if let Some(payload) = stream {
            parts.push(row(i as u64, ReductionNode::Leaf(payload.finalize())));
        }
    }
    parts.push(row(3, ReductionNode::Leaf(tags.finalize())));
    Some(ReductionNode::Nested(parts))
}

// The staking tracker visitor at 0x472ea70 owns only child zero.
fn staking(field: &[u8], allocations: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    let child = project(0, field, 41, allocations, links)?;
    Some(row(40, ReductionNode::Nested(vec![child])))
}

// #115 0x3d2a5f0 wraps one ordered map. Each value visits the same
// address-set destination, followed by a separate raw qword.
fn multi_sig(field: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    use super::{Stream, address_sets::append_members, group};
    let child = project(0, field, 56, inputs, |records| {
        let mut members = Stream::new();
        let mut counts = Stream::new();
        let mut words = Stream::new();
        let mut visited = BTreeSet::new();
        for item in records {
            append_members(item, inputs, &mut visited, &mut members)?;
            counts.append(&item[16..24]);
            words.append(&item[24..32]);
        }
        let sets = group([members.finish(), counts.finish()]);
        Some(group([Some(sets), words.finish()]))
    })?;
    Some(row(35, ReductionNode::Nested(vec![child])))
}

// The sole child of 0x3b84a10 is a 64-byte record. The value visitor
// 0x364cba0 reads the packed time before the preceding raw word.
fn validator_stream(field: &[u8], inputs: &BTreeMap<u64, &[u8]>) -> Option<ReductionRow> {
    use super::{Stream, bucket_guards::guard, group, optional};
    let map = project(0, &field[16..48], 48, inputs, |rows| {
        let mut times = Stream::new();
        let mut words = Stream::new();
        for row in rows {
            times.time(&row[8..20]);
            words.append(&row[..8]);
        }
        Some(group([times.finish(), words.finish()]))
    })?;
    let value = match u32::from_le_bytes(field[..4].try_into().unwrap()) {
        0 => None,
        1 => Some(ReductionNode::Leaf(blake3_hash(&field[8..16]))),
        _ => return None,
    };
    let child = group([
        Some(map.value),
        Some(optional(value)),
        Some(guard(&field[48..64])),
    ]);
    Some(row(48, group([Some(child)])))
}

pub(super) fn rows(
    image: &[u8],
    allocations: &BTreeMap<u64, &[u8]>,
) -> impl Iterator<Item = ReductionRow> {
    [
        project(19, &image[0x3f88..0x3fa8], 48, allocations, |records| {
            display_names(records, allocations)
        }),
        project(21, &image[0x3fa8..0x3fc8], 48, allocations, scheduled),
        project(34, &image[0x3ff8..0x4018], 56, allocations, user_state),
        staking(&image[0x40a0..0x40c0], allocations),
        multi_sig(&image[0x4018..0x4038], allocations),
        validator_stream(&image[0x37f0..0x3830], allocations),
        project(49, &image[0x4138..0x4158], 32, allocations, remaining),
    ]
    .into_iter()
    .flatten()
}
