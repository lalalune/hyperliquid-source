//! Out-of-crate stand-ins for the two callees that node #115 reaches through
//! the GOT from 0x3c0de20: 0x3c479c0 (spot token/wei) and 0x3bf4b00 (hold
//! raise). Only their call ABI matters for the byte comparison.
#![forbid(unsafe_code)]

pub struct Meta {
    pub a: u64,
    pub ptr: *const [u64; 4],
    pub len: usize,
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub head: [u8; 0x10],
    pub meta: Meta,
    pub rest: [u64; 8],
}

#[inline(never)]
pub fn spot_token_wei(meta: &Meta, spot: usize, base: bool, sz: u64, px: u64) -> (usize, Option<u64>) {
    std::hint::black_box((meta.len, spot, base));
    (spot, sz.checked_mul(px))
}

#[inline(never)]
pub fn spot_hold_raise(sc: &mut SpotClearinghouse, user: &[u8; 20], token: usize, wei: u64) -> bool {
    std::hint::black_box((&mut sc.rest, user, token, wei)).3 != 0
}
