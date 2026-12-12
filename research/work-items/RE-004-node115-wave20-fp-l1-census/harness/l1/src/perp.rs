//! `l1/src/perp_meta.rs` per-asset scaled quantity helpers.
use std::hint::black_box;

use crate::err::L1Err;

/// Perp asset row (32 B): `sz_decimals` at +0x1d.
#[repr(C)]
pub struct PerpAsset {
    pub a: [u64; 3],
    pub pad: [u8; 5],
    pub sz_decimals: u8,
    pub tail: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub assets: Vec<PerpAsset>,
    pub mid: [u64; 7],
    pub pdi: usize,
}

impl PerpMeta {
    #[inline]
    fn asset_info(&self, asset: usize) -> Option<&PerpAsset> {
        let (pdi, local) = (asset / 10_000, asset % 10_000);
        if pdi == self.pdi { self.assets.get(local) } else { None }
    }
}

/// Exported (GOT-called) decimal scaling; body not modelled.
#[inline(never)]
pub fn scale_wire(x: u64, mode: u8, decimals: u8) -> Result<u64, L1Err> {
    black_box((x, mode, decimals));
    black_box(Ok(x))
}

macro_rules! px_variant {
    ($name:ident, |$r:ident| $tail:expr) => {
        #[inline(never)]
        pub fn $name(meta: &PerpMeta, asset: usize, x: u64) -> Result<u64, L1Err> {
            let info = meta.asset_info(asset).unwrap();
            let d = 6 - info.sz_decimals;
            let $r = scale_wire(x, 2, d);
            $tail
        }
    };
}
px_variant!(scaled_px_t3be28a0, |r| r.ok().filter(|v| *v != 0).ok_or(L1Err::ZeroPx));
px_variant!(scaled_px_t3be28a0_b, |r| {
    let v = r.map_err(|_| L1Err::ZeroPx)?;
    if v == 0 { Err(L1Err::ZeroPx) } else { Ok(v) }
});
px_variant!(scaled_px_t3be28a0_c, |r| match r {
    Ok(v) if v != 0 => Ok(v),
    _ => Err(L1Err::ZeroPx),
});
px_variant!(scaled_px_t3be28a0_d, |r| r.ok().and_then(std::num::NonZeroU64::new).map(|v| v.get()).ok_or(L1Err::ZeroPx));

px_variant!(scaled_px_t3be28a0_e, |r| match r {
    Ok(v) => std::num::NonZeroU64::new(v).map(|v| v.get()).ok_or(L1Err::ZeroPx),
    Err(e) => {
        drop(e);
        Err(L1Err::ZeroPx)
    }
});
px_variant!(scaled_px_t3be28a0_f, |r| match r {
    Ok(v) => Some(v).filter(|v| *v != 0).ok_or(L1Err::ZeroPx),
    Err(_) => Err(L1Err::ZeroPx),
});

#[inline(never)]
pub fn anchor() {
    black_box(scaled_px_t3be28a0_e as fn(&PerpMeta, usize, u64) -> Result<u64, L1Err>);
    black_box(scaled_px_t3be28a0_f as fn(&PerpMeta, usize, u64) -> Result<u64, L1Err>);
    black_box(scaled_px_t3be28a0 as fn(&PerpMeta, usize, u64) -> Result<u64, L1Err>);
    black_box(scaled_px_t3be28a0_b as fn(&PerpMeta, usize, u64) -> Result<u64, L1Err>);
    black_box(scaled_px_t3be28a0_c as fn(&PerpMeta, usize, u64) -> Result<u64, L1Err>);
    black_box(scaled_px_t3be28a0_d as fn(&PerpMeta, usize, u64) -> Result<u64, L1Err>);
}
