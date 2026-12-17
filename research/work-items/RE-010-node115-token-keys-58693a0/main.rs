//! RE-010 #3924. Probe source for the #115 token-key arm at 0x58693a0.
//! AdmissionKey, Market, Selection and keys() are copied verbatim from
//! src/action-dispatch/src/checks.rs and transfers.rs. Error and Ctx are
//! inferred: one error word 0xfa, Ok niche 0x1a2 and a length at +0xb8.
use std::collections::BTreeSet;
use std::hint::black_box;
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}

/// Declaration order matters for error precedence. The insertion comparator
/// at 0x243d590 orders the 16-byte keys by (outer kind, inner kind, payload).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AdmissionKey {
    Dex(usize),
    Market(Market),
    Token(usize),
    Outcome,
    /// Tag 6. The second check uses the inverse of the payload bit.
    Explicit(bool),
}

pub type Selection = BTreeSet<AdmissionKey>;

#[inline]
pub(crate) fn keys(token: usize, from: Option<usize>, to: Option<usize>) -> Selection {
    let endpoints = std::iter::once(from).chain(std::iter::once(to));
    std::iter::once(AdmissionKey::Token(token))
        .chain(endpoints.filter_map(|dex| dex.map(AdmissionKey::Dex)))
        .collect()
}

#[repr(u16)]
pub enum Error { First = 0, UnknownToken = 0xfa, Other([u64; 4]) = 0x1a1 }
#[repr(C)]
pub struct Ctx { pad: [u64; 23], len: usize }
#[inline(never)]
pub fn token_keys(token: &usize, ctx: &Ctx) -> Result<Selection, Error> {
    if *token < ctx.len { Ok(keys(*token, None, None)) } else { Err(Error::UnknownToken) }
}
fn main() {
    let c = Ctx { pad: [0; 23], len: black_box(3) };
    let f: fn(&usize, &Ctx) -> Result<Selection, Error> = black_box(token_keys);
    let _ = black_box(f(black_box(&1), &c));
}
