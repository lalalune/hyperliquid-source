//! Stand-in for node #115 code that lives in a crate other than `l1`
//! (calls into it are GOT-indirect in the target). Bodies are placeholders;
//! only the call boundary is modelled.
#![forbid(unsafe_code)]

use std::hint::black_box;

/// Out-of-crate `#[track_caller]` quantity-overflow alert sink (node #115
/// calls it GOT-indirect with a `(kind, &'static Location)` pair).
#[track_caller]
#[inline(never)]
pub fn qty_alert(kind: u8) {
    let loc = std::panic::Location::caller();
    black_box((kind, loc));
}

/// Opaque, possibly-unwinding element destructor body (models a node type
/// whose `Drop` reaches code LLVM cannot prove `nounwind`).
#[inline(never)]
pub fn opaque_drop(p: &mut [u64]) {
    if black_box(p.is_empty()) {
        panic!("opaque_drop");
    }
    black_box(p);
}
