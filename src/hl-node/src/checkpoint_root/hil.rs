//! Compact hil at +0x3830. Slot 51 passes four ordered groups to
//! 0x41ad9a0. The mode is a nested discriminant, not a single byte leaf.
use super::optional;
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};

pub(super) fn rows(image: &[u8]) -> [ReductionRow; 1] {
    let field = &image[0x3830..0x3851];
    let word = |offset| ReductionNode::Leaf(blake3_hash(&field[offset..offset + 8]));
    let mode = match field[0x20] {
        0 => 0u64,
        1 => 1,
        _ => 2,
    };
    let mode = ReductionNode::Nested(vec![ReductionRow {
        index: 0,
        value: ReductionNode::Leaf(blake3_hash(&mode.to_le_bytes())),
    }]);
    let half_life = optional((field[..4] == 1u32.to_le_bytes()).then(|| word(8)));
    [ReductionRow {
        index: 51,
        value: ReductionNode::Nested(
            [mode, half_life, word(0x10), word(0x18)]
                .into_iter()
                .enumerate()
                .map(|(i, value)| ReductionRow {
                    index: i as u64,
                    value,
                })
                .collect(),
        ),
    }]
}
