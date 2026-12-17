#![forbid(unsafe_code)]
//! Integer conversions between token units (`l1/src/spot_meta.rs`).

use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;

/// Spot pair row (32 B): `[base_token, quote_token]` at `+0x00..+0x10`.
#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
}

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 9],           // +0x00
    pub sz_decimals: u8,           // +0x48
    pub wei_decimals: u8,          // +0x49
    pub pad4a: [u8; 0x158 - 0x4a], // +0x4a
}

const TEN: NonZeroU64 = NonZeroU64::new(10).unwrap();

impl TokenInfo {
    fn factor(&self) -> Option<NonZeroU64> {
        let exponent = self.wei_decimals.checked_sub(self.sz_decimals)?;
        TEN.checked_pow(exponent.into())
    }

    /// Wei per size unit.
    fn wei_per_sz(&self) -> NonZeroU64 {
        self.factor().unwrap()
    }
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,   // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
}

impl SpotMeta {
    fn token(&self, token: usize) -> &TokenInfo {
        self.token_infos.get(token).unwrap()
    }
}

static FORCED: LazyLock<String> = LazyLock::new(|| black_box(String::new()));

/// Target `0x46aa2e0` (387 B).
#[inline(never)]
pub fn wei_div_46aa2e0(amount: u64, token: usize, divisor: u64, meta: &SpotMeta) -> u64 {
    let factor = meta.token(token).wei_per_sz().get();
    let value = match amount.checked_mul(factor) {
        Some(product) => product.checked_div(divisor),
        None => amount.checked_div(divisor).and_then(|quotient| quotient.checked_mul(factor)),
    };
    match value {
        Some(0) => {
            LazyLock::force(&FORCED);
            1
        }
        Some(value) => value,
        None => 0,
    }
}

/// `a * b / divisor`, dividing first when the product overflows.
fn mul_div(a: u64, b: u64, divisor: NonZeroU64) -> Option<u64> {
    if let Some(product) = a.checked_mul(b) {
        return Some(product / divisor);
    }
    let (x, y) = if a % divisor == 0 {
        (a / divisor, b)
    } else if b % divisor == 0 {
        (a, b / divisor)
    } else {
        (a.max(b) / divisor, a.min(b))
    };
    x.checked_mul(y)
}

/// Target `0x3c201e0` (421 B).
#[inline(never)]
pub fn quote_3c201e0(sz: u64, px: u64, spot: usize, meta: &SpotMeta) -> u64 {
    let [_, quote] = meta.spot_infos[spot].tokens;
    let divisor = meta.token(quote).wei_per_sz();
    mul_div(sz, px, divisor).and_then(NonZeroU64::new).map_or(0, NonZeroU64::get)
}

#[inline(never)]
pub fn anchor() {
    black_box(wei_div_46aa2e0 as fn(u64, usize, u64, &SpotMeta) -> u64);
    black_box(quote_3c201e0 as fn(u64, u64, usize, &SpotMeta) -> u64);
}
