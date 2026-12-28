#![forbid(unsafe_code)]

use core::hint::black_box;
use core::num::NonZeroU64;

#[repr(C)]
pub struct Meta {
    pub pairs: Vec<[usize; 4]>,
    pub tokens: Vec<Token>,
    pub gap: [usize; 3],
}

#[repr(C)]
pub struct Token {
    pub prefix: [u8; 80],
    pub pairs: Vec<usize>,
    pub suffix: [u8; 240],
}

#[repr(C)]
pub struct Classes(pub [u64; 4]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Same,
    Unpaired = 3,
    Missing,
    Above = 8,
    Equal,
}

#[inline(never)]
pub fn opposite(
    c: &Classes,
    pair: usize,
    price: NonZeroU64,
    m: &Meta,
) -> Result<(usize, NonZeroU64), Error> {
    let _ = black_box((c, m));
    let raw = 100_000_000u64
        .checked_sub(black_box(price.get()))
        .ok_or(Error::Above)?;
    Ok((black_box(pair) ^ 1, NonZeroU64::new(raw).ok_or(Error::Equal)?))
}
