//! The slot 47 quantity at 0x43c6a50 has two leaves. Its second visitor
//! consumes no bytes, independent of the following compact field.
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};

pub(super) fn quantity(bytes: &[u8]) -> ReductionNode {
    ReductionNode::Nested(vec![
        ReductionRow {
            index: 0,
            value: ReductionNode::Leaf(blake3_hash(bytes)),
        },
        ReductionRow {
            index: 1,
            value: ReductionNode::Leaf(blake3_hash(&[])),
        },
    ])
}

pub(super) fn rows(image: &[u8]) -> [ReductionRow; 1] {
    [ReductionRow {
        index: 47,
        value: quantity(&image[0x4268..0x4270]),
    }]
}
