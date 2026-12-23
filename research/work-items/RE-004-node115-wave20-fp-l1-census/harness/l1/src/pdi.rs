//! `l1/src/asset/pdi.rs` perp-dex asset id ranges (`pdi * 10_000 + local`).
use std::hint::black_box;

#[repr(C)]
pub struct PerpDexInfo {
    pub head: [u8; 0x50],
    pub pdi: usize,
    pub tail: [u64; 4],
}

impl PerpDexInfo {
    /// pdi.rs:32 — global asset ids for a local index range.
    #[inline(never)]
    pub fn asset_ids(&self, locals: std::ops::Range<usize>) -> Vec<usize> {
        locals.map(move |i| crate::asset::pdi::encode(self.pdi, i)).collect()
    }

    /// Two ranges collected through the same closure type (the node collects
    /// these id ranges from several call sites, keeping `from_iter` out of line).
    #[inline(never)]
    pub fn asset_ids2(&self, a: std::ops::Range<usize>, b: std::ops::Range<usize>) -> (Vec<usize>, Vec<usize>) {
        let f = move |i| crate::asset::pdi::encode(self.pdi, i);
        (a.map(f).collect(), b.map(f).collect())
    }
}

#[repr(C)]
pub struct PerpDexInfoB {
    pub head: [u8; 0x50],
    pub pdi: usize,
    pub tail: [u64; 4],
}

impl PerpDexInfoB {
    #[inline(never)]
    pub fn asset_ids2(&self, a: std::ops::Range<usize>, b: std::ops::Range<usize>) -> (Vec<usize>, Vec<usize>) {
        let f = move |i| i + self.pdi * 10_000;
        (a.map(f).collect(), b.map(f).collect())
    }
}

#[repr(C)]
pub struct PerpDexInfoC {
    pub head: [u8; 0x50],
    pub pdi: usize,
    pub tail: [u64; 4],
}

impl PerpDexInfoC {
    #[inline(never)]
    pub fn asset_ids2(&self, a: std::ops::Range<usize>, b: std::ops::Range<usize>) -> (Vec<usize>, Vec<usize>) {
        let f = move |i| 10_000 * self.pdi + i;
        (a.map(f).collect(), b.map(f).collect())
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(PerpDexInfoB::asset_ids2 as fn(&PerpDexInfoB, std::ops::Range<usize>, std::ops::Range<usize>) -> (Vec<usize>, Vec<usize>));
    black_box(PerpDexInfoC::asset_ids2 as fn(&PerpDexInfoC, std::ops::Range<usize>, std::ops::Range<usize>) -> (Vec<usize>, Vec<usize>));
    black_box(PerpDexInfo::asset_ids as fn(&PerpDexInfo, std::ops::Range<usize>) -> Vec<usize>);
    black_box(PerpDexInfo::asset_ids2 as fn(&PerpDexInfo, std::ops::Range<usize>, std::ops::Range<usize>) -> (Vec<usize>, Vec<usize>));
}
