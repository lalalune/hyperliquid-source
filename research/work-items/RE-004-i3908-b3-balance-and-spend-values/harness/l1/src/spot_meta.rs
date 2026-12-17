#![forbid(unsafe_code)]
//! `l1/src/spot_meta.rs` size/wei conversions between a pair's two tokens.

use std::hint::black_box;
use std::num::NonZeroU64;

/// Spot pair row (32 B): `[base_token, quote_token]` at `+0x00..+0x10`.
#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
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
    pub spot_infos: Vec<SpotInfo>,    // +0x00
    pub token_infos: Vec<TokenInfo>,  // +0x18
    pub pad30: [u64; 3],              // +0x30
    pub outcomes: [u64; 9],           // +0x48, opaque outcome side table
    pub pad90: [u8; 0x308 - 0x90],    // +0x90
}

impl TokenInfo {
    /// `10^(wei_decimals - sz_decimals)`, `None` on underflow or overflow.
    fn wei_per_sz(&self) -> Option<u64> {
        let decimals = self.wei_decimals.checked_sub(self.sz_decimals)?;
        10u64.checked_pow(decimals as u32)
    }
}

impl SpotMeta {
    #[inline]
    pub fn spot(&self, spot: usize) -> &SpotInfo {
        &self.spot_infos[spot]
    }

    #[inline]
    pub fn token(&self, token: usize) -> &TokenInfo {
        self.token_infos.get(token).unwrap()
    }
}

/// Target `0x3c479c0` (277 B): token and wei amount an order spends. A buy
/// spends `px * sz` of the quote token, a sell `sz * 10^decimals` of the base
/// token. The amount is `None` when the product overflows.
#[inline(never)]
pub fn spent_token_and_wei_3c479c0(
    meta: &SpotMeta,
    spot: usize,
    is_buy: bool,
    px: u64,
    sz: u64,
) -> (usize, Option<u64>) {
    let info = meta.spot(spot);
    let (token, wei) = if is_buy {
        (info.tokens[1], px.checked_mul(sz).ok_or(()))
    } else {
        let base = info.tokens[0];
        let wei_per_sz = meta.token(base).wei_per_sz().unwrap();
        (base, sz.checked_mul(wei_per_sz).ok_or(()))
    };
    (token, wei.ok())
}

/// Target `0x3f10820` (286 B): `ceil(amount * 10^decimals / divisor)` in 128
/// bits, or 0 when the quotient does not fit `u64`. The target performs no
/// divisor-zero test, hence the non-zero type.
#[inline(never)]
pub fn scaled_div_ceil_3f10820(
    amount: u64,
    divisor: NonZeroU64,
    token: usize,
    meta: &SpotMeta,
) -> u64 {
    let wei_per_sz = meta.token(token).wei_per_sz().unwrap();
    u64::try_from((amount as u128 * wei_per_sz as u128).div_ceil(divisor.get() as u128)).unwrap_or(0)
}

#[inline(never)]
pub fn anchor() {
    black_box(spent_token_and_wei_3c479c0 as fn(&SpotMeta, usize, bool, u64, u64) -> (usize, Option<u64>));
    black_box(scaled_div_ceil_3f10820 as fn(u64, NonZeroU64, usize, &SpotMeta) -> u64);
}
