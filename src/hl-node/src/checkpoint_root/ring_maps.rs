//! Materialized ordered Address maps. Only two-span buffers are decoded
//! for nonempty maps. Never treat the alternate iterator as a ring.
use node115_abci::abci_hash::{Blake3Hasher, ReductionNode, ReductionRow, blake3_hash};
use node115_rmp_ring_slices::ring_slices;
use std::{collections::BTreeMap, iter::Chain, slice::ChunksExact};

type Records<'a> = Chain<ChunksExact<'a, u8>, ChunksExact<'a, u8>>;

fn word(field: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(field[at..at + 8].try_into().unwrap())
}

fn ring<'a>(
    field: &[u8],
    stride: usize,
    allocations: &'a BTreeMap<u64, &[u8]>,
) -> Option<Records<'a>> {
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

fn project<'a>(
    index: u64,
    field: &[u8],
    stride: usize,
    allocations: &'a BTreeMap<u64, &[u8]>,
    values: impl FnOnce(Records<'a>) -> Option<ReductionNode>,
) -> Option<ReductionRow> {
    let mut children = Vec::with_capacity(3);
    if word(field, 24) != 0 {
        let records = ring(field, stride, allocations)?;
        let mut keys = Blake3Hasher::new();
        for item in records.clone() {
            keys.update(&item[..20]);
        }
        children.push(row(0, ReductionNode::Leaf(keys.finalize())));
        children.push(row(1, values(records)?));
    }
    children.push(row(2, ReductionNode::Leaf(blake3_hash(&field[24..32]))));
    Some(row(index, ReductionNode::Nested(children)))
}

// #115 0x4da2e60. Each row appends a qword to the *same* quantity
// branch. Its no-write sibling occurs once even across both spans.
fn remaining(records: Records<'_>) -> Option<ReductionNode> {
    let mut amounts = Blake3Hasher::new();
    for item in records {
        amounts.update(&item[24..32]);
    }
    Some(ReductionNode::Nested(vec![
        row(0, ReductionNode::Leaf(amounts.finalize())),
        row(1, ReductionNode::Leaf(blake3_hash(&[]))),
    ]))
}

pub(super) fn rows(
    image: &[u8],
    allocations: &BTreeMap<u64, &[u8]>,
) -> impl Iterator<Item = ReductionRow> {
    [project(
        49,
        &image[0x4138..0x4158],
        32,
        allocations,
        remaining,
    )]
    .into_iter()
    .flatten()
}
