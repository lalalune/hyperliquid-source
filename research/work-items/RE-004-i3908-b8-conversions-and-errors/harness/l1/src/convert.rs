#![forbid(unsafe_code)]
//! Integer conversions between token units (`l1/src/spot_meta.rs`).

use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;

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
    pub spot_infos: Vec<[u64; 4]>,   // +0x00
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

#[inline(never)]
pub fn anchor() {
    black_box(wei_div_46aa2e0 as fn(u64, usize, u64, &SpotMeta) -> u64);
}
