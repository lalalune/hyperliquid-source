// SPDX-License-Identifier: MIT
//! Error of the state code: 0x70 bytes, tag u16 at +0, `Ok` niche 0x1a2. Only the variants used here carry their meaning.
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Text(String) = 1,
    Texts(Vec<String>) = 2,
    Other(Box<dyn std::error::Error + Send + Sync>) = 3,
    TwoTexts(String, String) = 4,
    Rows(Vec<(String, Vec<u64>)>) = 5,
    Nested(Box<L1Error>) = 6,
    Pairs(Vec<[u64; 2]>, u64, String) = 7,
    Words(u64, Vec<u16>) = 8,
    Boxed(u64, Box<[u32]>, String) = 9,
    Three(u64, String, String, String) = 10,
    Tree(std::collections::BTreeMap<u64, String>) = 11,
    Shared(std::sync::Arc<String>) = 12,
    InvalidSpot(usize) = 0x66,
    Parse(std::num::ParseIntError) = 0xbc,
    NotAllowedNow = 0x91,
    Halted = 0x108,
    Label(&'static str) = 0xee,
    InvalidToken(usize) = 0xfa,
    UnknownToken = 0xfb,
    OutOfRange(usize) = 0x154,
    TextTooLong = 0x158,
    NotEnabled = 0x185,
    Last = 0x1a1,
}
const _: [(); 0x70] = [(); std::mem::size_of::<L1Error>()];
