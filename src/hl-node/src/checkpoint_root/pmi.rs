//! Raw slot 54 at 0x4d3f050. The pointer advances one byte on tag 1.
//! Address bytes are consumed directly, before any text rendering.
use super::optional;
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};

pub(super) fn rows(image: &[u8]) -> [ReductionRow; 1] {
    let address =
        (image[0x42b0] == 1).then(|| ReductionNode::Leaf(blake3_hash(&image[0x42b1..0x42c5])));
    [ReductionRow {
        index: 54,
        value: optional(address),
    }]
}
