//! Order book table stand-ins. Strides and vector offsets are observed.
#![forbid(unsafe_code)]
use errors::NodeError;

#[repr(C)]
pub struct Side(pub [u64; 21]);
#[repr(C)]
pub struct Book {
    pub first: Side,
    pub second: [u64; 15],
}
#[repr(C)]
pub struct Books {
    pub books: Vec<Book>,
    pub unread_018: [u64; 61],
}
const _: () = assert!(size_of::<Books>() == 512 && size_of::<Book>() == 288);

pub struct PerpDexes(pub Vec<Books>);
impl PerpDexes {
    pub fn get(&self, dex: usize) -> Result<&Books, NodeError> {
        self.0.get(dex).ok_or(NodeError::MissingIndex)
    }
    pub fn dex(&self, dex: usize) -> &Books {
        self.get(dex).unwrap()
    }
}
