//! Stand-in for node #115 code that lives in a crate other than `l1`
//! (calls into it are GOT-indirect in the target). Bodies are placeholders;
//! only the call boundary is modelled.
#![forbid(unsafe_code)]

use std::hint::black_box;

/// Opaque, possibly-unwinding element destructor body (models a node type
/// whose `Drop` reaches code LLVM cannot prove `nounwind`).
#[inline(never)]
pub fn opaque_drop(p: &mut [u64]) {
    if black_box(p.is_empty()) {
        panic!("opaque_drop");
    }
    black_box(p);
}

// ---------------------------------------------------------------------------
// Separate-CGU model of `l1/src/dex_registry/clearinghouses.rs`. In node #115
// these accessors live in a different codegen unit from most callers and are
// only inlined at ThinLTO post-link time; a crate boundary reproduces that.
// ---------------------------------------------------------------------------

/// 0x70-byte, 16-aligned L1 error envelope; `UnknownPdi` = 0x156.
#[repr(u16)]
#[derive(Debug)]
enum L1Err {
    Pad([u128; 6]) = 0,
    UnknownPdi = 0x156,
    Ok = 0x1a2,
}

#[inline(never)]
fn opaque_may_unwind(p: &mut L1Err) {
    if black_box(p as *mut L1Err as usize) == 1 {
        panic!("drop");
    }
}

impl Drop for L1Err {
    #[inline(never)]
    fn drop(&mut self) {
        opaque_may_unwind(self);
    }
}

/// `Clearinghouse` (0x510 B).
#[repr(C)]
pub struct Clearinghouse {
    pub pad0: [u8; 0x58],
    pub f58: usize,
    pub pad1: [u8; 0x510 - 0x60],
}

/// `Clearinghouses::get(pdi)` (clearinghouses.rs:11).
pub fn ch_get(chs: &[Clearinghouse], pdi: usize) -> &Clearinghouse {
    chs.get(pdi).ok_or(L1Err::UnknownPdi).unwrap()
}

/// Out-of-crate `#[track_caller]` quantity-overflow alert sink (node #115
/// calls it GOT-indirect with a `(kind, &'static Location)` pair).
#[track_caller]
#[inline(never)]
pub fn qty_alert(kind: u8) {
    let loc = std::panic::Location::caller();
    black_box((kind, loc));
}

/// Separate-CGU model: spot asset offset (`+ 100_000_000`, saturating).
pub fn spot_asset_offset(x: u64) -> u64 {
    match x.checked_add(100_000_000) {
        Some(s) => s,
        None => x.saturating_add(100_000_000),
    }
}

/// Separate-CGU model: `10 * a + b` (saturating).
pub fn tenfold_plus(a: u64, b: bool) -> u64 {
    a.saturating_mul(10).saturating_add(b as u64)
}
