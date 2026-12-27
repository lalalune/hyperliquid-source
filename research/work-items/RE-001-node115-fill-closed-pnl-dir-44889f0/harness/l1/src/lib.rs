#![forbid(unsafe_code)]

use std::hint::black_box;
use std::num::NonZeroU64;
use std::panic::Location;

static POW10_SZ: [f64; 256] = {
    let mut arr = [0.0f64; 256];
    let mut cur = 1.0f64;
    let mut i = 0;
    while i < 256 {
        arr[i] = cur;
        cur *= 10.0;
        i += 1;
    }
    arr
};

static POW10_PX: [f64; 256] = {
    let mut arr = [0.0f64; 256];
    let mut cur = 1.0f64;
    let mut i = 0;
    while i < 256 {
        arr[i] = cur;
        cur *= 10.0;
        i += 1;
    }
    arr
};

#[inline(never)]
pub fn keep_pow10() {
    black_box((POW10_SZ.as_ptr(), POW10_PX.as_ptr()));
}

#[derive(Clone, Copy)]
pub struct PerpAssetInfo {
    pub _head: [u64; 3],
    pub _pad0: u32,
    pub _pad1: u8,
    pub sz_decimals: u8,
    pub _pad2: u8,
    pub _pad3: u8,
}

pub struct PerpMeta {
    pub universe: Vec<PerpAssetInfo>,
    pub _other: [u64; 7],
    pub pdi: usize,
}

impl PerpMeta {
    pub fn asset_info(&self, asset: usize) -> &PerpAssetInfo {
        if asset / 10000 == self.pdi {
            self.universe.get(asset % 10000)
        } else {
            None
        }
        .unwrap()
    }

    pub fn sz_decimals(&self, asset: usize) -> u8 {
        self.asset_info(asset).sz_decimals
    }

    pub fn px_decimals(&self, asset: usize) -> u8 {
        (6usize - usize::from(self.sz_decimals(asset))) as u8
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    Bid = 0,
    Ask = 1,
}

pub fn sz_to_f(sz: u64, asset: usize, meta: &PerpMeta) -> f64 {
    if sz == 0 {
        0.0
    } else {
        let dec = meta.sz_decimals(asset);
        (sz as f64) / POW10_SZ[usize::from(dec)]
    }
}

pub fn px_to_f(px: u64, asset: usize, meta: &PerpMeta) -> f64 {
    if px == 0 {
        0.0
    } else {
        let dec = meta.px_decimals(asset);
        (px as f64) / POW10_PX[usize::from(dec)]
    }
}

pub fn px_nonzero_to_f(px: NonZeroU64, asset: usize, meta: &PerpMeta) -> f64 {
    let dec = meta.px_decimals(asset);
    (px.get() as f64) / POW10_PX[usize::from(dec)]
}

pub fn sz_nonzero_to_f(sz: u64, asset: usize, meta: &PerpMeta) -> f64 {
    let dec = meta.sz_decimals(asset);
    (sz as f64) / POW10_SZ[usize::from(dec)]
}

pub fn sat_add_i64(a: i64, b: i64) -> i64 {
    a.checked_add(b).unwrap_or_else(|| {
        foundation::overflow_event(0, Location::caller());
        a.saturating_add(b)
    })
}

pub fn div_sz(ntl: u64, sz: u64) -> Option<NonZeroU64> {
    if sz == 0 || ntl < sz {
        None
    } else {
        NonZeroU64::new(ntl / sz)
    }
}
