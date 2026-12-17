//! Drain algorithm for the layout comparison.
use alloc::vec::Vec;

/// Move the allocation out before inspecting any row. Empty results still
/// own the original buffer, including when it was empty before the scan.
pub(crate) fn take_ready<T>(ready: &mut Vec<T>, keep: impl FnMut(&T) -> bool) -> Vec<T> {
    let mut rows = core::mem::take(ready);
    rows.retain(keep);
    rows
}
