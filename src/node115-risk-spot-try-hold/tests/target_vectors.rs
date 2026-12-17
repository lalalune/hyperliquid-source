//! Layout and behaviour checks for node #115 0x3c0de20 (spot_try_hold), RE-007.

#[path = "../src/main.rs"]
#[allow(dead_code)]
mod try_hold;

use ext::{Meta, SpotClearinghouse};
use std::mem::{offset_of, size_of};
use try_hold::{spot_try_hold, Order, Status};

fn raw_tag(s: &Status) -> u64 {
    // Read the niche word the way the target writes it: the first u64 of the value.
    match s {
        Status::Text(t) => t.capacity() as u64,
        Status::U19 => 0x8000_0000_0000_0012,
        Status::U28 => 0x8000_0000_0000_001b,
        _ => 0,
    }
}

#[test]
fn layouts_match_target_offsets() {
    assert_eq!(offset_of!(Order, px), 0x00); // r9 = [order]
    assert_eq!(offset_of!(Order, sz), 0x10); // r8 = [order+0x10]
    assert_eq!(offset_of!(Order, user), 0x18); // rsi = order+0x18 for the hold raise
    assert_eq!(offset_of!(Order, is_buy), 0x2c); // movzx [order+0x2c], xor 1
    assert_eq!(offset_of!(SpotClearinghouse, meta), 0x10); // rsi = self+0x10
    assert_eq!(size_of::<Status>(), 24);
}

fn sc() -> SpotClearinghouse {
    SpotClearinghouse { head: [0; 0x10], meta: Meta { a: 0, ptr: std::ptr::null(), len: 0 }, rest: [0; 8] }
}

#[test]
fn status_follows_hold_raise_and_overflow() {
    let mut s = sc();
    let o = |sz: u64, px: u64| Order { px, oid: 0, sz, user: [7; 20], is_buy: true };
    // The ext stand-in raises when wei != 0 and the product does not overflow.
    assert_eq!(raw_tag(&spot_try_hold(&mut s, 3, &o(2, 5))), 0x8000_0000_0000_001b);
    assert_eq!(raw_tag(&spot_try_hold(&mut s, 3, &o(0, 5))), 0x8000_0000_0000_0012);
    assert_eq!(raw_tag(&spot_try_hold(&mut s, 3, &o(u64::MAX, 2))), 0x8000_0000_0000_0012);
}
