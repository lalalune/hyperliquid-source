//! RE-010 #3924. Probe source for the #115 SystemSendAsset key selector at
//! 0x285c210 (twin 0x58c08c0). AdmissionKey, Market, Selection and keys() are
//! copied verbatim from src/action-dispatch/src/checks.rs and transfers.rs.
//! Error, Ctx and Args are inferred: Error is u16-tagged over 0..=0x1a1 with
//! out-of-line drop glue; DEX count at +0x7d0, token count at +0xb8.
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
pub enum Error {
    First = 0,
    S0(String) = 61,
    S1(String) = 62,
    S2(String) = 63,
    S3(String) = 64,
    S4(String) = 65,
    S5(String) = 66,
    S6(String) = 67,
    S7(String) = 68,
    S8(String) = 69,
    S9(String) = 70,
    S10(String) = 71,
    S11(String) = 72,
    S12(String) = 73,
    S13(String) = 74,
    S14(String) = 75,
    S15(String) = 76,
    S16(String) = 77,
    S17(String) = 78,
    S18(String) = 79,
    S19(String) = 80,
    S20(String) = 81,
    S21(String) = 82,
    S22(String) = 83,
    S23(String) = 84,
    S24(String) = 85,
    S25(String) = 86,
    S26(String) = 87,
    S27(String) = 88,
    S28(String) = 89,
    S29(String) = 90,
    S30(String) = 91,
    S31(String) = 92,
    S32(String) = 93,
    S33(String) = 94,
    S34(String) = 95,
    S35(String) = 96,
    S36(String) = 97,
    S37(String) = 98,
    S38(String) = 99,
    S39(String) = 100,
    Dyn(Box<dyn std::any::Any>) = 0x100,
    UnknownDex = 0x156,
    UnknownToken = 0xfa,
    Other(Vec<u64>, [u64; 11]) = 0x1a1,
}
#[repr(C)]
pub struct Ctx { pad: [u64; 21], tokens: Vec<u64>, pad2: [u64; 0xe0], dexes: Vec<u64> }
#[derive(Clone, Copy)]
pub struct Args { from: Option<usize>, to: Option<usize>, token: usize }
#[inline]
fn dex(ctx: &Ctx, d: usize) -> Result<usize, Error> { ctx.dexes.get(d).ok_or(Error::UnknownDex)?; Ok(d) }
#[inline(never)]
pub fn asset_keys(a: &Args, ctx: &Ctx) -> Result<Selection, Error> {
    let Args { from, to, token } = *a;
    let from = from.map(|d| dex(ctx, d)).transpose()?;
    let to = to.map(|d| dex(ctx, d)).transpose()?;
    if token >= ctx.tokens.len() { return Err(Error::UnknownToken); }
    Ok(keys(token, from, to))
}
fn main() {
    let c = Ctx { pad: [0; 21], tokens: black_box(vec![1]), pad2: [0; 0xe0], dexes: black_box(vec![2]) };
    let f: fn(&Args, &Ctx) -> Result<Selection, Error> = black_box(asset_keys);
    let _ = black_box(f(black_box(&Args { from: None, to: Some(1), token: 2 }), &c));
}
