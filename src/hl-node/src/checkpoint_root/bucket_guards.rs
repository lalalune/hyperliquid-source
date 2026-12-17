//! Shared BucketGuard shape for the standalone Exchange slots and auctions.
//! RE-009-node115-rmp-exchange-bucket-guards binds all six to 0x46f4560.
use node115_abci::abci_hash::{ReductionNode, ReductionRow, blake3_hash};

const GUARDS: [(u64, usize); 6] = [
    (4, 0x4158),
    (5, 0x4168),
    (14, 0x4178),
    (20, 0x4188),
    (33, 0x4198),
    (43, 0x41d8),
];

/// The caller has validated the complete compact image. The raw visitor
/// hashes last_bucket (+8) before bucket_millis (+0), including zero words.
pub(super) fn guard(bytes: &[u8]) -> ReductionNode {
    let child = |index, bytes: &[u8]| ReductionRow {
        index,
        value: ReductionNode::Leaf(blake3_hash(bytes)),
    };
    ReductionNode::Nested(vec![child(0, &bytes[8..]), child(1, &bytes[..8])])
}

pub(super) fn rows(image: &[u8]) -> impl Iterator<Item = ReductionRow> + '_ {
    GUARDS.into_iter().map(move |(index, offset)| ReductionRow {
        index,
        value: guard(&image[offset..offset + 16]),
    })
}
