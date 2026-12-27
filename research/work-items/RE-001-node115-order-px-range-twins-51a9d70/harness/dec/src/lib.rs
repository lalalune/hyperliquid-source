#![forbid(unsafe_code)]
//! Layout-equivalent stand-in for `l1::Error` (112 B, align 16, `#[repr(u16)]`,
//! `Ok` niche `0x1a2`), `Decimal` (16 B, align 4), `Px` (`NonZeroU64`), and
//! cross-crate decimal parser `0x43099f0` (GOT slot `0x64e4e60`).

use std::hint::black_box;
use std::num::NonZeroU64;

/// 112 bytes, 16-byte aligned, `u16` discriminant (`0..=0x1a1`);
/// `Result<_, Error>` uses niche `0x1a2` for `Ok`.
#[repr(u16)]
#[derive(Debug, PartialEq)]
pub enum Error<'a> {
    Pad([u128; 6]) = 0,
    OrderErrD9 = 0xd9,
    OrderErrDa = 0xda,
    OrderErrDb = 0xdb,
    TooLong(&'a String) = 0x158,
    Last = 0x1a1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decimal(pub [u32; 4]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Px(pub NonZeroU64);

/// Stand-in for `0x43099f0` (invoked through GOT `0x64e4e60`).
#[inline(never)]
pub fn parse_decimal<'a>(s: &str) -> Result<Decimal, Error<'a>> {
    let v = s.parse::<u64>().map_err(|_| Error::Pad(black_box([0; 6])))?;
    Ok(Decimal([0, 0, v as u32, (v >> 32) as u32]))
}
