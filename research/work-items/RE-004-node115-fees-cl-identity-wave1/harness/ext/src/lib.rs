//! Stand-in for node #115 code that lives in a crate other than `l1`
//! (calls into it are GOT-indirect in the target). Bodies are placeholders;
//! only the call boundary is modelled.
#![forbid(unsafe_code)]

pub mod l1_map;

use std::hint::black_box;

/// Out-of-crate `#[track_caller]` quantity-overflow alert sink (node #115
/// `0x4524e40`, called GOT-indirect with a `(kind, &'static Location)` pair).
#[track_caller]
#[inline(never)]
pub fn qty_alert(kind: u8) {
    let loc = std::panic::Location::caller();
    black_box((kind, loc));
}
