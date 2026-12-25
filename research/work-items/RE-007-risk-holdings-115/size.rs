// SPDX-License-Identifier: MIT
// Count zero transitions after insertion. Empty and saturated counts stay bounded.
pub(crate) fn mark_size(old: i64, new: i64, count: &mut u64) {
    if (old == 0) & (new != 0) {
        *count = count.saturating_add(1)
    } else if (new == 0) & (old != 0) & (*count != 0) {
        *count -= 1
    }
}
