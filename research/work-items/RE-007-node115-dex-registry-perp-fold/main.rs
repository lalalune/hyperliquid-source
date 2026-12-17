//! Clean-room rebuild of node #115 FDE 0x294b8d0 (407 B): the Vec::extend_trusted fold body for
//! perps.iter().map(|p| ...).collect::<Vec<Option<_>>>() in l1/dex_registry (issue 3920).
//! Layout offsets (0x50 pdi, 0x378 niche, 0x4a0 arg, 0x1330/0x4630 vecs, 0x510/0x200/0x110 strides) are
//! read from the target disassembly; field names are inferred, not observed.
#![allow(dead_code)]
use ext::{Big, L1Error, Y};
#[inline(always)]
fn build(big: &Big) -> Vec<Option<Y>> {
    big.perps.iter().map(move |p| if p.f378 == i64::MIN { None } else {
        ext::mk(p.f4a0, p, &big.v.get(p.pdi).ok_or(L1Error::UnknownPdi).unwrap().inner)
    }).collect()
}
#[inline(never)]
pub fn dexreg_perp_fold_a(big: &Big) -> Vec<Option<Y>> { build(big) }
#[inline(never)]
pub fn dexreg_perp_fold_b(big: &Big) -> Vec<Option<Y>> { build(big) }
fn main() {
    let c: &Big = std::hint::black_box(None::<&Big>).unwrap();
    let _ = std::hint::black_box(dexreg_perp_fold_a(c));
    let _ = std::hint::black_box(dexreg_perp_fold_b(c));
}
