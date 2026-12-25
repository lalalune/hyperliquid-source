use std::any::Any;

/// 112 bytes, 16-byte alignment. Observed tags: 0xfa, 0xfd, 0x191, 0x193; 0x1a2 is the first free one.
#[repr(u16)]
pub enum Error {
    First = 0,
    Boxed(Box<dyn Any + Send>) = 0x3d,
    Owned(String, String, Vec<u128>) = 0xf0,
    UnknownToken(u64) = 0xfa,
    TooLong(Excess) = 0x158,
    UnknownQuestion(u64) = 0xfd,
    Text(&'static str) = 0x191,
    Outcome(Code) = 0x193,
    Last([u16; 3], [u128; 6]) = 0x1a1,
}

/// One-byte code inside an outcome error.
#[derive(Clone, Copy)]
pub struct Code(pub u8);

/// Reasons without data.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Problem { Closed, Settled, Missing, Known, Full }

pub type Result<T> = std::result::Result<T, Error>;


/// Only the length at +0x18 of the result is written.
#[repr(C, align(16))]
pub struct Excess(pub std::mem::MaybeUninit<usize>, pub usize);
