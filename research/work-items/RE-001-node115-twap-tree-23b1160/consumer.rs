// SPDX-License-Identifier: MIT
#[unsafe(no_mangle)]
pub fn alternate(v: Vec<(Key, Value)>) -> std::collections::BTreeMap<Key, Value> {
    rows::tree(v)
}
