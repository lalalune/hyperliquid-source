//! RE-004 (issue 3908) clean-room model of node 115 FDE 0x2eddfa0: an enumerate/map/collect fold that pairs every
//! token of a dex with its asset id (dex * 10000 + index) and hands an owned copy of the token record to an
//! out-of-line constructor. Names and field meanings are inferred; MIT.
use std::hint::black_box;

/// 32-byte token record. Field order matters: the aggregate stores follow it, and the bool is placed at +0x1c
/// ahead of the u8 at +0x1d by rustc's niche-first layout.
pub struct Token {
    pub name: String,
    pub wei_decimals: u8,
    pub sz_decimals: u32,
    pub flag: bool,
}

#[repr(C)]
pub struct Meta {
    pub tokens: Vec<Token>,
    pub pad: [u64; 7],
    pub dex: u64,
}

pub struct Ctx {
    pub pad: [u64; 4],
}

pub struct Out {
    pub w: [u64; 8],
}

/// Opaque stand-in for the out-of-line constructor 0x2f18430 (not modelled).
#[inline(never)]
fn make(asset: u64, t: Token, ctx: &Ctx) -> Out {
    black_box((&t, ctx));
    let o = Out { w: [asset, t.sz_decimals as u64, t.flag as u64, t.wei_decimals as u64, t.name.len() as u64, 0, 0, 0] };
    drop(t);
    black_box(o)
}

#[inline(never)]
pub fn infos(meta: &Meta, ctx: &Ctx) -> Vec<Out> {
    meta.tokens
        .iter()
        .enumerate()
        .map(|(i, t)| (crate::asset::pdi::encode(meta.dex, i as u64), t))
        .map(|(a, t)| {
            let t = Token { wei_decimals: t.wei_decimals, name: t.name.clone(), sz_decimals: t.sz_decimals, flag: t.flag };
            make(a, t, ctx)
        })
        .collect()
}

pub fn anchor_te(m: &Meta, c: &Ctx) {
    black_box(infos(black_box(m), black_box(c)));
}
