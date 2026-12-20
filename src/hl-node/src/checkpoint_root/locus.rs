//! Root slot 0 groups sixteen Locus captures: descriptor 0x64a8160,
//! constructor 0x3d29f50 (sixteen 24-byte entries), visitor 0x3d2a000.
//! RE-009-node115-locus-context-root-captures binds every child and the
//! thirteen Context inputs to compact offsets from the Locus base, which is
//! the start of the compact image. A child without an established reader is
//! unknown (`None`), and slot 0 is published only when all sixteen are known.
use super::{
    address_sets, clocks::clock, locus_blp, locus_cls, locus_ctr, locus_ftr, locus_msc, locus_scl,
    locus_uac, locus_uar, locus_ust, locus_vlt, word_leaf,
};
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};
use node115_locus_scalar_root::LocusScalars;
use std::collections::BTreeMap;

pub(super) const LOCUS_CHILD_COUNT: usize = 16;

/// Named checkpoint keys in grouped visitor order (paths 0.0 to 0.15).
pub(super) const LOCUS_FIELDS: [&str; LOCUS_CHILD_COUNT] = [
    "ctx", "cls", "scl", "ftr", "ust", "chn", "pdl", "uaR", "blp", "qus", "ctr", "uac", "vlt",
    "hcm", "pmu", "msc",
];

/// Compact `qus` Address set descriptor (root ID, height, count) at Locus
/// +0xb78. Raw visitor 0x4511e20 streams 20-byte members from node
/// `8 + 20*i` and separately hashes the count read from descriptor +0x10.
const QUS: usize = 0xb78;

pub(super) type LocusChildren = [Option<ReductionNode>; LOCUS_CHILD_COUNT];

/// Qword leaf writer 0x14199b0 appends the eight little-endian bytes.
fn qword(image: &[u8], at: usize) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(&image[at..at + 8]))
}

/// Every child receives a visit, so indices are consecutive from zero.
fn dense(children: impl IntoIterator<Item = ReductionNode>) -> ReductionNode {
    ReductionNode::Nested(
        children
            .into_iter()
            .enumerate()
            .map(|(index, value)| ReductionRow {
                index: index as u64,
                value,
            })
            .collect(),
    )
}

/// Context visitor 0x43037c0 visits its thirteen inputs in source order.
/// Returns `None` for a value that is not a valid Rust tag or bool; that is
/// local fixture admission, not a claim about the native visitor.
fn context(image: &[u8]) -> Option<ReductionNode> {
    // tx_index, visitor 0x45146f0: only the low dword of the Option tag at
    // +0 is tested. Tag 1 hashes the index at +8 and then LE64 1. Any other
    // tag leaves child 0 a sentinel, which the reducer omits, and hashes 0.
    let tx_index = match u32::from_le_bytes(image[..4].try_into().unwrap()) {
        1 => dense([qword(image, 0x8), word_leaf(1)]),
        0 => ReductionNode::Nested(vec![ReductionRow {
            index: 1,
            value: word_leaf(0),
        }]),
        _ => return None,
    };
    // use_system_nonce, raw byte visitor 0x1419d40.
    let use_system_nonce = image[0x78];
    if use_system_nonce > 1 {
        return None;
    }
    Some(dense([
        qword(image, 0x10),                               // 0 hardfork_height
        dense([qword(image, 0x18), qword(image, 0x20)]), // 1 hardfork: version, round (0x4306e30)
        qword(image, 0x28),                               // 2 height
        tx_index,                                         // 3 tx_index
        qword(image, 0x30),                               // 4 round, thunk 0x457d610
        clock(&image[0x60..0x6c]),                        // 5 time, 0x3d5e950 -> 0x141b1e0
        clock(&image[0x6c..0x78]),                        // 6 prev_time
        qword(image, 0x38),                               // 7 next_oid
        qword(image, 0x40),                               // 8 next_lid
        qword(image, 0x48),                               // 9 next_twap_id
        qword(image, 0x50),                               // 10 system_nonce, thunk 0x4303720
        ReductionNode::Leaf(blake3_hash(&[use_system_nonce])), // 11 use_system_nonce
        qword(image, 0x58),                               // 12 mac
    ]))
}

/// Read all sixteen Locus children with established compact readers: ctx (0),
/// cls (1, complete only for an empty vector), scl (2), ftr (3), ust (4), the
/// four scalars chn, pdl, hcm and pmu (5, 6, 13, 14), uaR (7), blp (8), qus
/// (9), ctr (10), uac (11), vlt (12) and msc (15). `nodes` holds Address set
/// nodes; `allocations` holds map, vector, table, string and set buffers.
pub(super) fn children(
    image: &[u8],
    nodes: &BTreeMap<u64, &[u8]>,
    allocations: &BTreeMap<u64, &[u8]>,
) -> LocusChildren {
    let mut children: LocusChildren = std::array::from_fn(|_| None);
    children[0] = context(image);
    if let Ok(scalars) = LocusScalars::from_compact(image) {
        for row in scalars.root_rows() {
            children[row.index as usize] = Some(row.value);
        }
    }
    children[1] = locus_cls::subtree(
        &image[locus_cls::CLS..locus_cls::CLS + locus_cls::CLS_LEN],
        allocations,
    );
    children[2] = locus_scl::subtree(
        &image[locus_scl::SCL..locus_scl::SCL + locus_scl::SCL_LEN],
        nodes,
        allocations,
    );
    children[3] = locus_ftr::subtree(
        &image[locus_ftr::FTR..locus_ftr::FTR + locus_ftr::FTR_LEN],
        nodes,
        allocations,
    );
    children[4] = locus_ust::subtree(
        &image[locus_ust::UST..locus_ust::UST + locus_ust::UST_LEN],
        allocations,
    );
    children[7] = locus_uar::subtree(&image[locus_uar::UAR..locus_uar::UAR + 32], allocations);
    children[8] = locus_blp::subtree(
        &image[locus_blp::BLP..locus_blp::BLP + locus_blp::BLP_LEN],
        allocations,
    );
    children[9] = address_sets::subtree(&image[QUS..QUS + 24], nodes);
    children[10] = Some(locus_ctr::subtree(
        &image[locus_ctr::CTR..locus_ctr::CTR + locus_ctr::CTR_LEN],
    ));
    children[11] = locus_uac::subtree(
        &image[locus_uac::UAC..locus_uac::UAC + locus_uac::UAC_LEN],
        allocations,
    );
    children[12] = locus_vlt::subtree(&image[locus_vlt::VLT..locus_vlt::VLT + 32], allocations);
    children[15] = locus_msc::subtree(
        &image[locus_msc::MSC..locus_msc::MSC + locus_msc::MSC_LEN],
        allocations,
    );
    children
}

/// The complete slot 0 capture, or `None` while any child is unknown.
pub(super) fn group(children: &LocusChildren) -> Option<ReductionNode> {
    Some(dense(children.iter().cloned().collect::<Option<Vec<_>>>()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_zero_needs_every_child_and_keeps_native_order() {
        let leaf = |i: u8| ReductionNode::Leaf(blake3_hash(&[i]));
        let all: LocusChildren = std::array::from_fn(|i| Some(leaf(i as u8)));
        let ReductionNode::Nested(rows) = group(&all).unwrap() else {
            panic!("slot 0 is a branch")
        };
        assert_eq!(rows.len(), LOCUS_CHILD_COUNT);
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row.index, i as u64);
            assert_eq!(row.value, leaf(i as u8));
        }
        for missing in 0..LOCUS_CHILD_COUNT {
            let mut partial = all.clone();
            partial[missing] = None;
            assert_eq!(group(&partial), None);
        }
    }
}
