//! Three optional subtrees of the shared tagged root payload, on a fresh collector.
use crate::abci_hash::{Blake3Hasher, ReductionNode, ReductionRow, blake3_hash};

fn leaf(bytes: &[u8]) -> ReductionNode {
    ReductionNode::Leaf(blake3_hash(bytes))
}

fn row(index: u64, value: ReductionNode) -> ReductionRow {
    ReductionRow { index, value }
}

fn optional(value: Option<ReductionNode>) -> ReductionNode {
    let present = value.is_some();
    let mut children = Vec::with_capacity(2);
    if let Some(value) = value {
        children.push(row(0, value));
    }
    children.push(row(1, leaf(&u64::from(present).to_le_bytes())));
    ReductionNode::Nested(children)
}

/// Project the second, sixth and seventh fields (indices 1, 5 and 6).
/// The input starts at the shared payload, after the caller has selected its tag arm.
/// For a present nonempty vector the resolver supplies exactly the specified
/// rows from an offline image. The captured address is never dereferenced.
pub fn project_shared_presence<'a>(
    payload: &[u8; 0xb2],
    resolve: impl FnOnce(u64, usize) -> Option<&'a [[u8; 32]]>,
) -> Option<[ReductionRow; 3]> {
    let word_child = (payload[..4] == 1u32.to_le_bytes())
        .then(|| ReductionNode::Nested(vec![row(0, leaf(&payload[8..16])), row(1, leaf(&[]))]));
    let fixed_child = (payload[0xa1] == 1).then(|| leaf(&payload[0xa2..0xb2]));
    let vector_child = if payload[0x58..0x60] == (1u64 << 63).to_le_bytes() {
        None
    } else {
        let count_bytes = &payload[0x68..0x70];
        let count = usize::try_from(u64::from_le_bytes(count_bytes.try_into().ok()?)).ok()?;
        let mut vector = Vec::with_capacity(2);
        if count > 0 {
            let address = u64::from_le_bytes(payload[0x60..0x68].try_into().ok()?);
            let records = resolve(address, count)?;
            if records.len() != count {
                return None;
            }
            let mut first = Blake3Hasher::new();
            let mut second = Blake3Hasher::new();
            for record in records {
                first.update(&record[8..28]);
                second.update(&record[..8]);
            }
            vector.push(row(
                0,
                ReductionNode::Nested(vec![
                    row(0, ReductionNode::Leaf(first.finalize())),
                    row(1, ReductionNode::Leaf(second.finalize())),
                ]),
            ));
        }
        vector.push(row(1, leaf(count_bytes)));
        Some(ReductionNode::Nested(vec![
            row(0, leaf(&payload[0x78..0x8c])),
            row(1, leaf(&payload[0x70..0x78])),
            row(2, ReductionNode::Nested(vector)),
        ]))
    };
    Some([
        row(1, optional(word_child)),
        row(5, optional(fixed_child)),
        row(6, optional(vector_child)),
    ])
}
