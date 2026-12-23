//! Drop glue for a two-variant enum over alloy-consensus 2.1.1 TxEnvelope (#115 0x23013d0).
//!
//! The outer enum is a STAND-IN: #115 keeps no name for it. Its layout is read from the node: tag 8 (the first
//! niche value after the envelope tags 3..=7) holds a Signed<TxLegacy> (input Bytes at 0x20, hash OnceLock at
//! 0x108); every other tag is the envelope. The user! functions are build devices: they give the per-variant drops
//! (Signed<TxEip1559>, Signed<TxEip2930>, Signed<TxEip4844Variant>, TxEip7702) other callers so that they stay
//! out of line, as in #115. They are not claims about the node.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use alloy_consensus::{Signed, TxEip1559, TxEip2930, TxEip4844Variant, TxEip7702, TxEnvelope, TxLegacy};
use std::hint::black_box;

pub enum EnvelopeOrLegacyStandIn {
    Envelope(TxEnvelope),
    Legacy(Signed<TxLegacy>),
}

macro_rules! user {
    ($n:ident, $t:ty) => {
        #[inline(never)]
        pub fn $n(x: $t) {
            drop(black_box(x))
        }
    };
}
user!(d1, Signed<TxEip1559>);
user!(d2, Signed<TxEip2930>);
user!(d3, Signed<TxEip4844Variant>);
user!(d4, TxEip7702);
user!(d5, Signed<TxEip7702>);
user!(d7, Signed<TxLegacy>);
user!(d8, (TxEip7702, u32));
user!(d9, Option<TxEip7702>);
user!(d10, Vec<TxEip7702>);

#[inline(never)]
pub fn da(x: EnvelopeOrLegacyStandIn, y: EnvelopeOrLegacyStandIn) -> u8 {
    let r = black_box(&x) as *const _ as u8;
    drop(x);
    black_box(1u8);
    drop(y);
    r
}

#[inline(never)]
pub fn dz(v: Vec<EnvelopeOrLegacyStandIn>) {
    for x in v {
        if black_box(true) {
            drop(black_box(x))
        }
    }
}

fn main() {
    macro_rules! go {
        ($f:ident) => {
            if let Some(a) = black_box(None) {
                $f(a)
            }
        };
    }
    go!(d1);
    go!(d2);
    go!(d3);
    go!(d4);
    go!(d5);
    go!(d7);
    go!(d8);
    go!(d9);
    go!(d10);
    go!(dz);
    if let Some((a, b)) = black_box(None) {
        da(a, b);
    }
}
