//! Plain helpers that live in another crate than the row collectors.
use chrono::NaiveDateTime;

/// Milliseconds since the epoch; times before it count as zero.
pub fn millis(t: &NaiveDateTime) -> u64 {
    t.and_utc().timestamp_millis().max(0) as u64
}

const fn powers() -> [f64; 256] {
    let mut out = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        out[i] = out[i - 1] * 10.0;
        i += 1;
    }
    out
}
static POWERS_OF_TEN: [f64; 256] = powers();

#[repr(C)]
pub struct Token {
    pub before: [u64; 9],
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub after: [u64; 33],
}

#[repr(C)]
pub struct SpotMeta {
    pub before: [u64; 3],
    pub token_infos: Vec<Token>,
}

#[derive(Clone, Copy)]
pub struct TokenIndex(pub usize);
impl TokenIndex {
    #[inline]
    pub fn from_wei(self, meta: &SpotMeta, wei: u64) -> f64 {
        wei as f64 / POWERS_OF_TEN[meta.token_infos.get(self.0).unwrap().wei_decimals as usize]
    }
}
