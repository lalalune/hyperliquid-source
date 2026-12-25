//! RE-004 clean-room model of node 115 0x5a22c10 (736 B). Names inferred.
use crate::qa::{Item, Q};
use std::hint::black_box;

pub const POW10: [f64; 256] = { let mut t = [1.0f64; 256]; let mut i = 1; while i < 256 { t[i] = t[i - 1] * 10.0; i += 1; } t };

#[repr(C)]
pub struct AssetInfo {
    pub pad: [u8; 0x1d],
    pub sz_decimals: u8,
    pub pad2: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<AssetInfo>,
    pub pad: [u64; 7],
    pub dex: u64,
}

#[repr(C)]
pub struct Fills {
    pub items: Vec<Item>,
    pub pad: [u64; 4],
    pub x: u64,
    pub coin: [u8; 17],
}

pub enum Out {
    Ok { coin: [u8; 17], sz: f64, px: f64, x: u64 },
    Fail { coin: [u8; 17], x: u64 },
}

impl PerpMeta {
    #[inline]
    pub fn asset(&self, id: u64) -> Option<&AssetInfo> {
        if id / 10000 == self.dex { self.universe.get((id % 10000) as usize) } else { None }
    }
}

#[inline(never)]
pub fn summarize(f: &Fills, meta: &PerpMeta) -> Out {
    let x = f.x;
    match crate::qa::aggregate_inl(&f.items) {
        Some(r) => {
            let info = meta.asset(r.id).unwrap();
            let d = info.sz_decimals;
            let px_dec = px_decimals(d);
            let px = r.per.get() as f64 / POW10[px_dec as usize];
            let sz = r.a.0 as f64 / POW10[d as usize];
            Out::Ok { coin: f.coin, sz, px, x }
        }
        None => Out::Fail { coin: f.coin, x },
    }
}

















































































































#[inline]
fn px_decimals(d: u8) -> u8 {
                           6 - d
}

pub fn anchor_summarize(f: &Fills, m: &PerpMeta) { black_box(summarize(black_box(f), black_box(m))); }
