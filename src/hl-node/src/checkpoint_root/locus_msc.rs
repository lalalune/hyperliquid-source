//! Locus child 15 `msc` at Locus +0xa38: descriptor 0x6479560, visitor
//! 0x3d24cb0, packet RE-009-i11359-compact-locus-msc. The visitor passes
//! seven singleton slices to 0x41ae3e0 in this order. The binary64 at +0x20
//! goes through 0x1603ec0 -> slot 0x64df4d0 -> 0x1419900, which appends its
//! eight stored bytes. The bool bytes use 0x1419d40, the qwords 0x14199b0.
//! `uts` at +0 is the 32-byte ring-or-tree Address map read by
//! `ring_maps::project` (visitor 0x3c57ad0: stride 0x20, qword value at
//! +0x18, each value appended to one shared stream).
use super::{Stream, group, ring_maps};
use node115_abci::abci_hash::{ReductionNode, blake3_hash};
use std::collections::BTreeMap;

/// Offset of `msc` from the Locus base (captures.tsv row 0.15).
pub(super) const MSC: usize = 0xa38;
/// Extent of the field: `ctr` starts at Locus +0xa78.
pub(super) const MSC_LEN: usize = 0x40;
const APW: usize = 0x20;
const APE: usize = 0x38;
const TSE: usize = 0x39;
const MTS: usize = 0x28;
const NTS: usize = 0x30;
const UTS: usize = 0;
const UTS_ROW: usize = 0x20;
const SCR: usize = 0x3a;

fn bytes(field: &[u8], at: usize, len: usize) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(&field[at..at + len]))
}

/// Local admission: a Rust bool is 0 or 1. The native writer appends the
/// stored byte without testing it.
fn flag(field: &[u8], at: usize) -> Option<ReductionNode> {
    (field[at] <= 1).then(|| bytes(field, at, 1))
}

pub(super) fn subtree(field: &[u8], allocations: &BTreeMap<u64, &[u8]>) -> Option<ReductionNode> {
    let uts = ring_maps::project(5, &field[UTS..UTS + 32], UTS_ROW, allocations, |values| {
        let mut stream = Stream::new();
        for value in values {
            stream.append(&value[..8]);
        }
        stream.finish()
    })?;
    Some(group([
        Some(bytes(field, APW, 8)),
        Some(flag(field, APE)?),
        Some(flag(field, TSE)?),
        Some(bytes(field, MTS, 8)),
        Some(bytes(field, NTS, 8)),
        Some(uts.value),
        Some(flag(field, SCR)?),
    ]))
}
