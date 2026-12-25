//! Both lanes of the books reader at node #115 0x46deb90.
use crate::{counter_quote, Book, Code, Ctx};
use std::num::NonZeroU64;

#[repr(C)]
pub struct BookEntry {
    pub prefix: [u64; 33],
    pub value: NonZeroU64,
    pub suffix: [u64; 2],
}

#[repr(C)]
pub struct PairReader<'a> {
    pub entries: &'a Vec<BookEntry>,
    pub native: &'a usize,
    pub book: &'a Book,
    pub ctx: &'a Ctx,
}

impl PairReader<'_> {
    #[inline]
    fn read(&self, index: usize) -> Result<NonZeroU64, Code> {
        let value = self.entries[index].value;
        if index == *self.native {
            Ok(value)
        } else {
            counter_quote(self.book, index, value.get(), self.ctx).map(|quote| quote.room)
        }
    }
}

#[inline(never)]
pub fn read_pair(indices: &[usize; 2], reader: &PairReader<'_>) -> [Result<NonZeroU64, Code>; 2] {
    let [left, right] = *indices;
    [reader.read(left), reader.read(right)]
}
