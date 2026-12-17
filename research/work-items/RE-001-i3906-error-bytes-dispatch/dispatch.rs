//! Offline compiler witness for Rust Error and Bytes static dispatch tables.
use bytes::Bytes;
use std::error::Error;
use std::fmt::{self, Display, Formatter};

#[derive(Debug)]
pub struct Sample(u64);

impl Display for Sample {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}

impl Error for Sample {}

#[inline(never)]
pub fn as_error(value: &Sample) -> &dyn Error {
    value
}

#[inline(never)]
pub fn as_static(data: &'static [u8]) -> Bytes {
    Bytes::from_static(data)
}
