#![forbid(unsafe_code)]
#![allow(dead_code)]
//! RE-007 #3916: common unique quote token of a spot pair, node #115 0x3c049a0 (86 B).
//! The callee stands in for the assets function SpotMeta::pair_unique_quote_tokens (0x46dfab0);
//! its body here is a placeholder and is not compared. Type and variant names are inferred.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum E { V0 = 0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, Mismatch = 15, V16, V17 }

pub struct PairTokens { pad0: [u8; 0x18], pub tok_a: usize, pad1: [u8; 0x18], pub tok_b: usize }
pub struct SpotMeta { pub a: Vec<u64>, pub b: Vec<u64> }

/// Three variants: the error arm is tag 1 and two arms carry the u64 at +8.
#[derive(Clone, Copy, Debug)]
pub enum Slot { Unique(u64), Other(E), Many(u64) }

#[inline(never)]
fn pair_unique_quote_tokens(pair: &PairTokens, meta: &SpotMeta) -> [Slot; 2] {
    let a = if meta.a.len() == pair.tok_a { Slot::Unique(meta.a[0]) } else { Slot::Other(E::V0) };
    let b = if meta.b.len() == pair.tok_b { Slot::Unique(meta.b[0]) } else { Slot::Other(E::V0) };
    [a, b]
}

#[inline(never)]
fn pair_quote_token(pair: &PairTokens, meta: &SpotMeta) -> Result<u64, E> {
    let q = pair_unique_quote_tokens(pair, meta);
    let a = match q[0] { Slot::Other(e) => return Err(e), Slot::Unique(a) | Slot::Many(a) => a };
    let b = match q[1] { Slot::Other(e) => return Err(e), Slot::Unique(b) | Slot::Many(b) => b };
    if a == b { Ok(a) } else { Err(E::Mismatch) }
}

/// Takes both addresses, as the node does through its GOT slot, so the callee keeps its signature.
fn main() {
    let f: fn(&PairTokens, &SpotMeta) -> [Slot; 2] = pair_unique_quote_tokens;
    let g: fn(&PairTokens, &SpotMeta) -> Result<u64, E> = pair_quote_token;
    core::hint::black_box((f, g));
}
