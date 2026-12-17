//! Fresh Exchange auction branches at 0x4d3e9b0. The outer option
//! and inner end_gas_wei option share one low dword (2, 0 or 1).
use super::{bucket_guards::guard, initial_balance::quantity, optional};
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};

fn auction(field: &[u8]) -> ReductionNode {
    let tag = u32::from_le_bytes(field[..4].try_into().unwrap());
    optional((tag != 2).then(|| {
        // 0x3d1ebc0 supplies six singleton groups, in visitor order.
        let entries = [
            guard(&field[0x10..0x20]),
            quantity(&field[0x28..0x30]),
            optional((tag == 1).then(|| quantity(&field[8..16]))),
            ReductionNode::Leaf(blake3_hash(&field[0x30..0x38])),
            ReductionNode::Leaf(blake3_hash(&field[0x20..0x28])),
            quantity(&field[0x38..0x40]),
        ];
        ReductionNode::Nested(
            entries
                .into_iter()
                .enumerate()
                .map(|(i, value)| ReductionRow {
                    index: i as u64,
                    value,
                })
                .collect(),
        )
    }))
}

pub(super) fn rows(image: &[u8]) -> [ReductionRow; 3] {
    [(28, 0x3a00), (29, 0x3a40), (30, 0x3a80)].map(|(index, offset)| ReductionRow {
        index,
        value: auction(&image[offset..offset + 64]),
    })
}
