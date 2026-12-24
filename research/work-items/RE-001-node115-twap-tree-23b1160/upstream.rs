// SPDX-License-Identifier: MIT
#[inline(never)]
pub fn tree(entries: Vec<(Key, Value)>) -> BTreeMap<Key, Value> {
    entries.into_iter().collect()
}
