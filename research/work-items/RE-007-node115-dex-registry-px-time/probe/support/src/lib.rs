//! Stand-ins for definitions the node 115 dex_registry code imports from another crate (MIT).
//! Only their signatures matter; both functions are reached through the GOT in the target.
#![forbid(unsafe_code)]
use chrono::NaiveDateTime;

pub struct Cx { pub x: Vec<u64> }
pub struct Px { pub v: Vec<u64> }
/// Clearinghouse (0x510 B); only its address is used here.
pub struct Ch { _p: [u8; 0x510] }
/// 24-byte request passed by reference: clearinghouse, state +0x80, state +0x670.
pub struct Req3<'a> { pub ch: &'a Ch, pub opt: &'a Option<[u64; 1]>, pub px: &'a Px }

/// Integer price of an address (0 = none). The by-value address is opaque to the caller.
#[inline(never)]
pub fn query(c: &Cx, mut a: [u8; 20], r: Req3<'_>) -> u64 {
    std::hint::black_box((c as *const Cx, &mut a, r.ch as *const Ch));
    1
}
/// Time associated with an address.
#[inline(never)]
pub fn time(c: &Cx, mut a: [u8; 20]) -> NaiveDateTime {
    std::hint::black_box((c as *const Cx, &mut a));
    NaiveDateTime::default()
}
