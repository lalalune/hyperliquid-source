// SPDX-License-Identifier: MIT
// Expose two callers to keep RawVec's allocation layout arguments live.
#[unsafe(no_mangle)]
pub fn append_key(keys: &mut Vec<Key>, key: Key) {
    keys.push(key)
}

#[unsafe(no_mangle)]
pub fn reserve_words(words: &mut Vec<u64>, count: usize) {
    words.reserve(count)
}
