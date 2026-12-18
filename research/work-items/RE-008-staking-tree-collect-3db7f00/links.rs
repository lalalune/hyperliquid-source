// SPDX-License-Identifier: MIT
// Layout inferred from the link map's 41-byte rows and 20-byte key comparisons.
#[unsafe(no_mangle)]
pub fn links(d: std::collections::VecDeque<(K, Link)>) -> std::collections::BTreeMap<K, Link> {
    d.into_iter().collect()
}
