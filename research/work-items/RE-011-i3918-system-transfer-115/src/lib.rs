#![forbid(unsafe_code)]
use alloy_primitives::B256;
#[inline(never)]
pub fn push_word(words: &mut Vec<B256>, word: B256) {
    words.push(word)
}
