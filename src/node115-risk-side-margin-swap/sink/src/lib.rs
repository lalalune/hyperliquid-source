// SPDX-License-Identifier: MIT
//! Stand-in for the out-of-line quantity overflow sink (node #115 0x4524e40, another
//! crate in the target). Not a target function; it only has to stay opaque.
use std::panic::Location;
use std::sync::atomic::{AtomicU64, Ordering};

pub static ALERTS: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
pub fn quantity_alert(kind: u8, location: &'static Location<'static>) {
    ALERTS.fetch_add(1, Ordering::Relaxed);
    std::hint::black_box((kind, location));
}

/// Stand-in for the out-of-line user predicate (node #115 0x421a520, another crate in the target); not a target function.
#[inline(never)]
pub fn reserved(user: &[u8; 20]) -> bool {
    std::hint::black_box(user)[0] == 0xff
}
