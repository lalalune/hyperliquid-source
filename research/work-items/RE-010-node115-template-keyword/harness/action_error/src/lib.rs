//! MIT. Stand-in for the action error enum: size 0x70, alignment 16, Ok niche 0x1a2.
use std::mem::MaybeUninit;
#[repr(C, align(16))]
pub struct Excess(MaybeUninit<usize>, usize);
#[repr(u16)]
pub enum Error {
    Other = 0,
    TooLong(Excess) = 0x158,
    Invalid(&'static str) = 0x191,
    Wide([u128; 6]) = 0x1a1,
}
impl Error {
    pub fn too_long(s: String) -> Self { let n = s.len(); drop(s); Error::TooLong(Excess(MaybeUninit::uninit(), n)) }
}
