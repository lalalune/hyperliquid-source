//! Stand-in for the serializer; the error is bincode 2's `EncodeError` by layout.
use std::hint::black_box;
pub enum EncodeError {
    UnexpectedEnd,
    Borrowed { type_name: &'static str },
    Other(&'static str),
    OtherString(String),
    InvalidPath,
    Io { inner: std::io::Error, index: usize },
    LockFailed { type_name: &'static str },
    InvalidSystemTime { inner: std::time::SystemTimeError, time: Box<std::time::SystemTime> },
}
#[inline(never)]
pub(crate) fn encode<T>(value: &T, limit: Option<usize>) -> Result<Vec<u8>, EncodeError> {
    black_box((value, limit));
    assert!(black_box(true));
    Err(EncodeError::UnexpectedEnd)
}
