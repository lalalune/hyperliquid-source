//! RE-009. Logical projection of the fresh #115 Exchange visitor at 0x4d3f3a0.
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};

fn leaf(index: u64, input: &[u8]) -> ReductionRow {
    ReductionRow {
        index,
        value: ReductionNode::Leaf(blake3_hash(input)),
    }
}

/// The caller supplies a materialized compact image. This mirrors the raw
/// DWORD test, including on noncanonical inputs. It does no restore validation.
pub fn account_value_row(image: &[u8; 0x42c8]) -> ReductionRow {
    let present = image[0x10f8..0x10fc] == 1u32.to_le_bytes();
    let mut children = Vec::with_capacity(1 + usize::from(present));
    if present {
        // 0x5106a90 passes +8 to 0x4d3f7f0, which reads only the
        // destination. A fresh second leaf therefore hashes zero bytes.
        let quantity = vec![leaf(0, &image[0x1100..0x1108]), leaf(1, &[])];
        children.push(ReductionRow {
            index: 0,
            value: ReductionNode::Nested(quantity),
        });
    }
    children.push(leaf(1, &u64::from(present).to_le_bytes()));
    ReductionRow {
        index: 26,
        value: ReductionNode::Nested(children),
    }
}
