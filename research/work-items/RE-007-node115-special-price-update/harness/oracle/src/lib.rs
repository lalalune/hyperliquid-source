//! Stand-in for the reference oracle check at 0x366f900; only its signature matters here.
use std::hint::black_box;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Time {
    pub date: u32,
    pub secs: u32,
    pub nanos: u32,
}
#[repr(C)]
pub struct Meta(pub [u64; 11]);
#[repr(C)]
pub struct ReferenceOracle(pub [u64; 20]);

/// Says whether the new price has to wait.
#[inline(never)]
pub fn holds(oracle: &mut ReferenceOracle, time: &Time, chain: u8, native: bool, px: f64, old_px: f64, meta: &Meta) -> bool {
    if black_box(false) {
        panic!("callee")
    }
    black_box((oracle, time, chain, native, px, old_px, meta));
    black_box(false)
}
