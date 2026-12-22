//! RE-004 reconstruction model of node 115 FDE 0x3bfa910 (spot balance apply-delta). MIT.
#![forbid(unsafe_code)]
pub mod qtys;
pub mod sb;
pub mod sbm;
pub mod spot_clearinghouse;

use std::hint::black_box;
use std::panic::Location;

/// Stand-in for the qtys overflow alert (target: GOT slot 0x64e4ea8, edi = 0, rsi = Location).
#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}
