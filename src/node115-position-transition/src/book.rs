//! Position collection updates in node #115 at ELF VA 0x4205f50.
use crate::merge::{Position, Saturation};

/// One occupied destination in the first traversal, with a resolved source
/// lookup. None represents the tag-2 result (only the tag is initialized).
/// Returns the store to collection +0x20, including a saturated re-store.
/// Assumes the destination still equals the snapshot and diagnostics return.
pub fn merge_occupied(
    destination: &mut Position,
    incoming: Option<&Position>,
    count: u64,
    report: impl FnMut(Saturation),
) -> Option<u64> {
    let source = incoming?;
    let mut updated = *destination;
    let before = updated.size;
    updated.merge(source, report);
    *destination = updated;
    match (before, updated.size) {
        (0, 0) => None,
        (0, _) => Some(count.saturating_add(1)),
        (_, 0) => count.checked_sub(1),
        _ => None,
    }
}
