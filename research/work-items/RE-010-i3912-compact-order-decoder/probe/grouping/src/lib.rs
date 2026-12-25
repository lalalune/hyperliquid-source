#![forbid(unsafe_code)]
//! First field of the compact order body: 0, 1 and 2 are the named groupings, n >= 3 is priority n - 3.
use wire_error::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grouping {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(u32),
}

pub fn priority(p: u32) -> Result<u32, Error> {
    if p <= 100_000_000 { Ok(p) } else { Err(Error::V182) }
}

/// The error of `priority` (tag 0xb6) is built and dropped; the caller sees tag 0xb5.
pub fn grouping(n: u32) -> Result<Grouping, Error> {
    Ok(match n {
        0 => Grouping::Na,
        1 => Grouping::NormalTpsl,
        2 => Grouping::PositionTpsl,
        _ => Grouping::P(priority(n - 3).map_err(|_| Error::V181)?),
    })
}

/// Keeps a separate copy of the error's drop glue in this unit; #115 calls 0x42320d0 here and
/// 0x36dae30 everywhere else.
#[inline(never)]
pub fn drop_error(e: Error) {
    drop(e)
}
