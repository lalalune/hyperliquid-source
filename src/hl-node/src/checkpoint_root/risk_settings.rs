//! Slots 37 and 42. The cooldown raw visitor at 0x4d3f5c0 selects
//! the low dword only. The six limits use the argument order of 0x44e7560.
use super::optional;
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};

pub(super) fn rows(image: &[u8]) -> [ReductionRow; 2] {
    let word = |at| ReductionNode::Leaf(blake3_hash(&image[at..at + 8]));
    let cooldown = (image[0x37e0..0x37e4] == 1u32.to_le_bytes()).then(|| word(0x37e8));
    let limits = [8, 16, 24, 32, 0, 40]
        .into_iter()
        .enumerate()
        .map(|(i, offset)| ReductionRow {
            index: i as u64,
            value: word(0x41a8 + offset),
        })
        .collect();
    [
        ReductionRow {
            index: 37,
            value: optional(cooldown),
        },
        ReductionRow {
            index: 42,
            value: ReductionNode::Nested(limits),
        },
    ]
}
