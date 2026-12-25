//! Boundary of the JSON reader: the reader state, the boxed error and the uploaded value with their
//! layouts. Nothing is parsed.
use std::{fmt, hint::black_box};

/// Borrowed bytes with the position and the start of the raw buffer.
struct SliceRead<'a> { slice: &'a [u8], index: usize, raw_buffering_start_index: usize }
/// Borrowed text and the reader over its bytes.
pub struct StrRead<'a> { delegate: SliceRead<'a>, data: &'a str }
impl<'a> StrRead<'a> {
    pub fn new(text: &'a str) -> Self {
        StrRead { delegate: SliceRead { slice: text.as_bytes(), index: 0, raw_buffering_start_index: 0 }, data: text }
    }
}

#[derive(Debug)]
pub struct Error(Box<[u64; 5]>);
impl fmt::Display for Error { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("json") } }
impl std::error::Error for Error {}

/// Number text, and a map with its entries and its index table (72 bytes with the hash keys).
pub struct Map { pub entries: Vec<(u64, String, Value)>, pub table: Vec<u64>, pub rest: [u64; 3] }
/// A JSON value: 72 bytes.
pub enum Value { Null, Bool(bool), Number(String), String(String), Array(Vec<Value>), Object(Map) }

#[inline(never)]
pub fn from_trait<T>(read: StrRead<'_>) -> Result<T, Error> {
    black_box(read);
    if black_box(false) { panic!() }
    black_box(None).unwrap()
}
pub fn from_str<T>(text: &str) -> Result<T, Error> { from_trait(StrRead::new(text)) }
