//! Compact slot 11. The two Time options at +8 and +0x14 use the date
//! dword as their niche, not their seconds or the resulting epoch value.
use super::{clocks::clock, optional};
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};

pub(super) fn rows(image: &[u8]) -> [ReductionRow; 1] {
    let field = &image[0x4200..0x4220];
    // 0x15d1553 tests the complete first packed word before reading the clock.
    let time = |bytes: &[u8]| optional((bytes[..4] != [0; 4]).then(|| clock(bytes)));
    let fields = [
        ReductionNode::Leaf(blake3_hash(&field[..8])),
        time(&field[8..20]),
        time(&field[20..32]),
    ];
    [ReductionRow {
        index: 11,
        value: ReductionNode::Nested(
            fields
                .into_iter()
                .enumerate()
                .map(|(index, value)| ReductionRow {
                    index: index as u64,
                    value,
                })
                .collect(),
        ),
    }]
}
