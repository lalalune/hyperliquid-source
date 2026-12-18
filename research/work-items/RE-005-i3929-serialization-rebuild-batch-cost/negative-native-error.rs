//! Independently authored MIT reconstruction of the size-result wrapper only.
#![allow(dead_code)]
pub enum EncodeError {
    UnexpectedEnd,
    Borrow { inner: core::cell::BorrowError, name: &'static str },
    Other(&'static str),
    OtherString(String),
    InvalidPath,
    Io { inner: std::io::Error, index: usize },
    Lock { name: &'static str },
    Time { inner: std::time::SystemTimeError, time: Box<std::time::SystemTime> },
}
#[repr(C)]
pub struct Encoder<'a> { pub config: Option<usize>, pub counter: &'a mut usize }
// The body is a harness dependency, NOT a reconstruction of 0x5b569b0.
// Its opaque callback makes every valid error variant and partial count reachable.
pub struct Input { pub callback: fn(&mut usize) -> Result<(), EncodeError> }
#[inline(never)]
#[no_mangle]
pub fn encode_batch(value: &&Input, e: &mut Encoder<'_>) -> Result<(), EncodeError> {
    (std::hint::black_box(value.callback))(std::hint::black_box(&mut *e.counter))
}
#[inline(never)]
#[no_mangle]
pub fn batch_cost(value: &Input) -> usize {
    let mut counter = 0;
    let mut encoder = Encoder { config: None, counter: &mut counter };
    let _ = encode_batch(&value, &mut encoder);
    counter
}
