#![forbid(unsafe_code)]
//! Spot ledger, quote-token map and clearinghouse rows read by the fee-token choice.
//! Offsets are observed in node 115 (0x54e46c0 / 0x54e50b0 / 0x2bfc4e0); names are inferences.

use std::hint::black_box;

use crate::l1_map::L1Map;

/// 20-byte account address, passed by value to the ledger and clearinghouse boundaries.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct User(pub [u8; 20]);

/// Every boundary may unwind, as the call sites in the target's LSDA assume.
#[inline(always)]
pub fn boundary() {
    if black_box(false) {
        panic!();
    }
}

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],           // +0x00
    pub name: String,              // +0x30
    pub sz_decimals: u8,           // +0x48
    pub wei_decimals: u8,          // +0x49
    pub pad4a: [u8; 0x158 - 0x4a], // +0x4a
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[u64; 4]>,   // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
}

impl SpotMeta {
    /// Boundary for the GOT slot of 0x3c49360 (body not modelled).
    #[inline(never)]
    pub fn usdc_wei_per_base_sz(&self, token: usize) -> u64 {
        boundary();
        black_box((self.token_infos.len(), token));
        black_box(1)
    }
}

/// Boundary for 0x4217e60, the rounded quote-to-token conversion (body not modelled).
#[inline(never)]
pub(crate) fn convert(amount: u64, token: usize, wei: u64, up: bool, meta: &SpotMeta) -> Option<u64> {
    boundary();
    black_box((amount, token, wei, up, meta.token_infos.len()));
    black_box(Some(amount))
}

/// Status of a quote token: only status 0 pays fees (two values; the peeled check at 0x54e4a32 relies on it).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QuoteStatus {
    Active,
    Disabled,
}

/// Spot ledger at state +0x80.
#[repr(C)]
pub struct Ledger {
    pub restricted: Option<usize>,                     // +0x00 (tag byte), +0x08
    pub meta: SpotMeta,                                // +0x10 (state +0x90)
    pub pad40: [u64; 87],                              // +0x40
    pub quote_token_to_status: L1Map<usize, QuoteStatus>, // +0x2f8 (state +0x378)
    pub pad318: [u64; 4],
}

impl Ledger {
    /// Boundary for 0x3bf4fa0: hold plus amount within the total (body not modelled).
    #[inline(never)]
    pub fn can_hold(&self, mut user: User, token: usize, amount: u64) -> bool {
        boundary();
        black_box(&mut user);
        black_box((self as *const _ as usize, token, amount));
        black_box(true)
    }
}

/// Margin mode of a clearinghouse row; the second variant is the niche i64::MIN at +0x378.
pub enum DexMode {
    Cross(Vec<u64>),
    Plain,
}

/// Clearinghouse row (0x510 B stride).
#[repr(C)]
pub struct Dex {
    pub pad00: [u64; 10],
    pub index: usize, // +0x50
    pub token: usize, // +0x58
    pub pad60: [u64; 99],
    pub mode: DexMode, // +0x378
    pub pad390: [u64; 48],
}

impl Dex {
    /// Boundary for 0x446bdd0: the user's withdrawable amount on this clearinghouse (body not modelled).
    #[inline(never)]
    pub fn available(&self, mut user: User) -> u64 {
        boundary();
        black_box(&mut user);
        black_box(self.index as u64)
    }
}

#[repr(C)]
pub struct Dexes {
    pub rows: Vec<Dex>,
}

#[repr(C)]
pub struct StateA {
    pub pad00: [u64; 15],
    pub cell: std::cell::Cell<u64>,
    pub ledger: Ledger, // +0x080
    pub pad3b8: [u64; 129],
    pub dexes: Dexes, // +0x7c0
}

#[repr(C)]
pub struct StateB {
    pub pad00: [u64; 15],
    pub cell: std::cell::Cell<u64>,
    pub ledger: Ledger, // +0x080
    pub pad3b8: [u64; 495],
    pub dexes: Dexes, // +0x1330
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<TokenInfo>() == 0x158 && size_of::<Dex>() == 0x510);
    assert!(offset_of!(Dex, mode) == 0x378 && offset_of!(Dex, token) == 0x58);
    assert!(offset_of!(Ledger, quote_token_to_status) == 0x2f8);
    assert!(offset_of!(StateA, dexes) == 0x7c0 && offset_of!(StateB, dexes) == 0x1330);
};

#[inline(never)]
pub fn anchor() {}
