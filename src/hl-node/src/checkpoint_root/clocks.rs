//! #115 standalone Exchange clocks share the slot 15 visitor 0x141b1e0.
//! RE-009-node115-rmp-exchange-times binds both additional source offsets.
use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, blake3_hash, signature_tracker::PackedDateTime,
};

/// Date is signed. The seconds and raw fraction are unsigned. Ignore the
/// packed date flag nibble exactly as the native visitor does.
pub(super) fn clock(bytes: &[u8]) -> ReductionNode {
    let time = PackedDateTime {
        date: i32::from_le_bytes(bytes[..4].try_into().unwrap()),
        secs: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        frac: u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
    };
    ReductionNode::Leaf(blake3_hash(&time.leaf_bytes()))
}

pub(super) fn rows(image: &[u8]) -> [ReductionRow; 2] {
    [(16, 0x4294), (45, 0x42a0)].map(|(index, offset)| ReductionRow {
        index,
        value: clock(&image[offset..offset + 12]),
    })
}
