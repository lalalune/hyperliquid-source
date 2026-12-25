// SPDX-License-Identifier: MIT
// Stand-in model of node 115 0x2f055b0, the spot-deploy gas-auction reply builder (see README.md).
// Meta::token keeps line 119 of l1/src/spot_meta.rs (its panic Location 0x64768d8 says 119:33).
use chrono::NaiveDateTime;
include!("tags.rs");
#[repr(C)]
pub struct Token { pub pad: [u64; 9], pub p2: u8, pub sz_decimals: u8, pub rest: [u8; 0x10e] }
#[repr(C)]
pub struct Meta { pub pairs: Vec<[u64; 4]>, pub tokens: Vec<Token> }
/// base/src/bucket_guard.rs BucketGuard (src/node115-base/src/bucket_guard.rs).
#[repr(C)]
pub struct BucketGuard { pub bucket_millis: u64, pub last_bucket: u64 }
/// Offsets observed in 0x2f055b0 (+0x0 end gas, +0x10 guard, +0x28 start gas, +0x30 token); +0x20 and +0x38 unused here.
#[repr(C)]
pub struct GasAuction { pub end_gas: Option<u64>, pub guard: BucketGuard, pub x: u64, pub start_gas: u64, pub token: usize, pub floor: u64 }
extern "Rust" {
    // GOT 0x64dffe8 -> 0x14c2c50 and GOT 0x64e6ac8 -> 0x3be5790.
    fn last_bucket_start_time(g: &BucketGuard) -> NaiveDateTime;
    fn current_gas(a: &GasAuction, now: u64) -> Result<u64, Error>;
}
const POW10: [f64; 256] = {
    let mut t = [1.0f64; 256];
    let mut i = 1;
    while i < 256 { t[i] = t[i - 1] * 10.0; i += 1; }
    t
};
pub struct GasInfo { pub start_time_seconds: u64, pub duration_seconds: u64, pub start_gas: f64, pub current_gas: Option<f64>, pub end_gas: Option<f64> }
fn unix_seconds(time: &NaiveDateTime) -> u64 { time.and_utc().timestamp().max(0) as u64 }
fn wei(meta: &Meta, token: usize, x: u64) -> f64 { x as f64 / POW10[meta.token(token).sz_decimals as usize] }
#[no_mangle]
pub fn gas_info(a: &GasAuction, meta: &Meta, now: u64) -> GasInfo {
    let GasAuction { ref guard, start_gas, end_gas, token, .. } = *a;
    let start_time_seconds = unix_seconds(&unsafe { last_bucket_start_time(guard) });
    GasInfo {
        start_time_seconds,
        duration_seconds: guard.bucket_millis / 1000,
        start_gas: wei(meta, token, start_gas),
        current_gas: unsafe { current_gas(a, now) }.ok().map(|g| wei(meta, token, g)),
        end_gas: end_gas.map(|g| wei(meta, token, g)),
    }
}











































































impl Meta {
    pub fn token(&self, i: usize) -> &Token {
             self.tokens.get(i).unwrap()
    }
}
