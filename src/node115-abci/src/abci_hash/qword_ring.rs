//! Reduction of the selected eight-byte ring in the slot-1 row value.
use super::{Blake3Hasher, ReductionNode, ReductionRow, blake3_hash};

/// Project an ordinary valid physical ring into the two children of its native
/// collector. Empty rings have only the count leaf, still at child index 1.
/// The native visitor subtracts capacity from the start at most once.
pub fn reduce_qword_ring(backing: &[u64], start: usize, count: usize) -> Option<ReductionNode> {
    let mut rows = Vec::with_capacity(2);
    if count != 0 {
        let capacity = backing.len();
        if count > capacity {
            return None;
        }
        let first = if start >= capacity {
            start - capacity
        } else {
            start
        };
        if first >= capacity {
            return None;
        }
        let tail_len = count.min(capacity - first);
        let words = backing[first..first + tail_len]
            .iter()
            .chain(&backing[..count - tail_len]);
        let mut hash = Blake3Hasher::new();
        for word in words {
            hash.update(&word.to_le_bytes());
        }
        rows.push(ReductionRow {
            index: 0,
            value: ReductionNode::Leaf(hash.finalize()),
        });
    }
    rows.push(ReductionRow {
        index: 1,
        value: ReductionNode::Leaf(blake3_hash(&u64::try_from(count).ok()?.to_le_bytes())),
    });
    Some(ReductionNode::Nested(rows))
}
