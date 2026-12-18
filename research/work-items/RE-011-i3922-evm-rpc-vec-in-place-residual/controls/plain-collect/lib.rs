#![forbid(unsafe_code)]

#[derive(Debug, Eq, PartialEq)]
pub struct Entry {
    pub words: [u64; 2],
    pub bytes: Vec<u8>,
}

#[inline(never)]
pub fn finish(iter: std::vec::IntoIter<Entry>) -> Vec<Entry> {
    iter.collect()
}
