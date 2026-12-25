//! Total-order Get through a two-level block-based SST index in Linux node #115.
use super::super::index_policy::{IndexKind, IndexPolicy};
use super::{BlockHandle, IndexLookupError, LookupError, OfflineBlockReader, index};
use node115_block_handle_codec::decode_varint64;

// The first directory entry is a restart, so its partition offset is
// absolute even in a delta index. All data including trailers precedes it.
// Obtain this bound even when seeking straight into a later partition.
// The ordinary visitor checks the complete directory, including this entry.
fn data_bound(mut top: &[u8], full: bool) -> Result<u64, IndexLookupError> {
    use IndexLookupError::Malformed;
    if top.len() <= 8 {
        // Only the canonical empty index can succeed without any entries.
        return Ok(0);
    }
    if index::length(&mut top)? != 0 {
        return Err(Malformed);
    }
    let n = index::length(&mut top)?;
    if full {
        index::length(&mut top)?;
    }
    let (_, value) = top.split_at_checked(n).ok_or(Malformed)?;
    decode_varint64(value, 0)
        .map(|(offset, _)| offset)
        .ok_or(Malformed)
}

/// The caller supplies the verified, decoded top index and an exclusive
/// upper bound for stored index partitions. Each visit receives a data
/// handle. True requests a successor, including across partition boundaries.
pub(super) fn visit(
    reader: &OfflineBlockReader<'_>,
    top: &[u8],
    policy: IndexPolicy,
    user_key: &[u8],
    snapshot: u64,
    index_end: u64,
    limit: usize,
    mut visit: impl FnMut(BlockHandle) -> bool,
) -> Result<(), LookupError> {
    if policy.kind != IndexKind::Partitioned {
        return Err(LookupError::Index(IndexLookupError::UnsupportedKind(
            policy.kind,
        )));
    }
    // PartitionedIndexBuilder uses the same flags in the directory and
    // every partition. Neither level encodes first internal keys.
    let ordered = IndexPolicy {
        kind: IndexKind::Binary,
        ..policy
    };
    let data_end = data_bound(top, ordered.full_values).map_err(LookupError::Index)?;
    let mut target = (user_key, snapshot);
    let mut last_end = 0;
    let mut result = Ok(());
    let mut more = true;
    index::visit_index_handles(top, ordered, user_key, snapshot, index_end, |partition| {
        // Seek(target) in the first partition. FindBlockForward uses
        // SeekToFirst thereafter. Empty user at the maximum snapshot
        // precedes or equals every supported bytewise point separator.
        let (key, sequence) = target;
        target = (&[], u64::MAX >> 8);
        // Index partitions use the empty dictionary even if data uses one.
        result = reader
            .read_checked_block_contents(partition, limit)
            .map_err(LookupError::Table)
            .and_then(|child| {
                let mut overlap = false;
                index::visit_index_handles(&child, ordered, key, sequence, data_end, |data| {
                    if data.offset < last_end {
                        overlap = true;
                        return false;
                    }
                    // The visitor checked this exact extent before calling us.
                    last_end = data.offset + data.size + 5;
                    more = visit(data);
                    more
                })
                .map_err(LookupError::Index)?;
                if overlap {
                    return Err(LookupError::Index(IndexLookupError::InvalidHandle));
                }
                Ok(())
            });
        result.is_ok() && more
    })
    .map_err(LookupError::Index)?;
    result
}
