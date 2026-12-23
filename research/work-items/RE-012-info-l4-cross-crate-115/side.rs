// SPDX-License-Identifier: MIT
// Keep the same pair projection available separately for layout comparison.
#[unsafe(no_mangle)]
pub fn spot_sides(b: &Book, m: &u64) -> [Vec<Entry>; 2] {
    sides(b, m)
}
