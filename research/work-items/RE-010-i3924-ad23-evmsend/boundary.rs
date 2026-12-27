// SPDX-License-Identifier: MIT
//! ABI projections for separately compiled calls. Only the caller is compared.
#![forbid(unsafe_code)]

use std::fmt;
use std::hint::black_box;

#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    First = 0,
    InvalidAddress = 0xbb,
    Unknown(String) = 0x107,
    Disabled = 0x108,
    Overflow(u64) = 0x154,
    // These are opaque diagnostic addresses observed before caller cleanup.
    // They may no longer be valid after the handler returns. Never dereference them.
    LongData(*const bytes::Bytes) = 0x157,
    LongText(*const String) = 0x158,
    GasLimit = 0x15e,
    Other([u128; 6]) = 0x1a1,
}

#[derive(Default)]
pub struct Tokens(pub Option<usize>);

#[inline(never)]
pub fn token_index(name: &str, tokens: &Tokens) -> Option<usize> {
    black_box(name);
    black_box(tokens.0)
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Encoding {
    Hex,
    Base58,
}

#[inline(never)]
pub fn parse_recipient(s: &str, encoding: Encoding) -> Result<[u8; 32], Error> {
    black_box((s, encoding));
    black_box(Err(Error::InvalidAddress))
}

#[derive(Copy, Clone)]
pub struct Address(pub [u8; 20]);

impl fmt::Debug for Address {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("0x")?;
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
