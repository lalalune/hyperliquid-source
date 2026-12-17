#![forbid(unsafe_code)]
/// Materialize an owned iterator of 32-byte ABI words, including partially
/// consumed front/back words. The input is the iterator state, not raw pointers.
#[inline(never)]
pub fn flatten_words(iter: std::iter::Flatten<std::vec::IntoIter<[u8; 32]>>) -> Vec<u8> {
    iter.collect()
}
