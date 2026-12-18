// SPDX-License-Identifier: MIT
// Additional stable-sort user for CGU partitioning. This export has no node attribution.
#[unsafe(no_mangle)]
pub fn rank(entries: &mut [(K, Link)]) {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
}
