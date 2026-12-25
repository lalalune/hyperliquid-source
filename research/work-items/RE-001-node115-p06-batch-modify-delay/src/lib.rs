// SPDX-License-Identifier: MIT
// RE-001-node115-p06-batch-modify-delay: the inner delay check that #115 BatchModifyAction::delay_secs
// (0x37b9ba0, RE-010-node115-action-logic-byte-matches) tail-calls at 0x3bf0630.
mod galloc {
    #[global_allocator]
    static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

// The 418-variant, 112-byte Error layout of RE-005 / RE-001-i3925-vaults-error-drop, unchanged.
include!("tags.rs");

// The 56-byte modify element (stride 0x38 in the caller): byte +0 is read as a side (0 or 1), byte +9 as
// a kind (2 continues, 3 ends the scan), u32 +0x20 as an asset id. Other bytes are not read here.
#[repr(C)] pub struct I56 { pub side: u8, pub b1: [u8; 8], pub kind: u8, pub b2: [u8; 6], pub w: [u64; 2], pub asset: u32, pub b3: [u32; 5] }
// The configuration read through rsi: a tag at +0 (non-zero caps the ratio), three f64 at +0x20/+0x28/+0x30.
#[repr(C)] pub struct P { pub tag: u64, pub w: [u64; 3], pub lo: f64, pub hi: f64, pub cap: f64 }

// Non-negative finite or 0.0; LLVM folds these tests into the fpclass range checks of #115.
#[inline]
fn san(x: f64) -> f64 { if x.is_finite() && x >= 0.0 { x } else { 0.0 } }
// +inf saturates to u64::MAX as f64 (0x459090 in #115 .rodata), anything else goes through san.
#[inline]
fn fin(x: f64) -> f64 { if x.is_infinite() && x.is_sign_positive() { u64::MAX as f64 } else { san(x) } }

#[inline(never)]
pub fn batch_modify_delay(p: &P, n: u32, mut it: std::slice::Iter<I56>) -> Result<f64, Error> {
    if n == 0 {
        return Ok(if it.all(|x| x.kind == 2 && x.side == 0) { 0.0 } else { p.hi });
    }
    let mut has0 = false;
    let mut has1 = false;
    for x in it {
        if x.kind != 2 { if x.kind == 3 { break } return Err(Error::E183) }
        let a = x.asset;
        if x.side == 1 { has1 = true } else if x.side == 0 { has0 = true } else { return Err(Error::E183) }
        if !(a < 100_000_000) && (a - 100_000_000) % 10 < 2 { return Err(Error::E185) }
    }
    if has0 && has1 { return Err(Error::E186) }
    if has0 { return Ok(0.0) }
    let cap = p.cap;
    let m = if p.tag != 0 { (n as f64 / 100_000_000.0).min(cap) } else { n as f64 / 100_000_000.0 };
    let r = 1.0 - m / cap;
    if !r.is_finite() || r < 0.0 || r > 1.0 { return Err(Error::E182) }
    let d = san(p.hi - p.lo);
    let t = san(r * d);
    Ok(fin(p.lo + t))
}
#[no_mangle]
pub fn keep() -> *const () { batch_modify_delay as *const () }
