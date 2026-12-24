//! Clean-room model for the RE-012 dec24 wave 7 windows of node #115 (issue #3927).
//! Compiled and compared only; the program is never run.
#![allow(dead_code)]
use chrono::NaiveDateTime;
use serde::Deserialize;
use std::hint::black_box;

mod jem_shim;
mod map_debug;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// 32-byte hash read as impl-serde's fixed-hash macro does.
pub struct H256([u8; 32]);
impl<'de> Deserialize<'de> for H256 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0u8; 32];
        impl_serde::serialize::deserialize_check_len(d, impl_serde::serialize::ExpectedLen::Exact(&mut bytes))?;
        Ok(H256(bytes))
    }
}
#[derive(Deserialize)]
pub struct VisorTimeLock {
    seen_time: NaiveDateTime,
    binary_hash: H256,
    socially_verified: bool,
    #[serde(default)]
    quorum_verified: bool,
}
/// Second user of the element decoders, so that they stay out of line.
#[derive(Deserialize)]
pub struct Other { t: Vec<NaiveDateTime>, h: Vec<H256>, b: Vec<bool>, l: Vec<VisorTimeLock> }

#[inline(never)]
pub fn read(b: &[u8]) -> Result<VisorTimeLock, rmp_serde::decode::Error> { rmp_serde::from_slice(b) }
#[inline(never)]
pub fn other(b: &[u8]) -> Result<Other, rmp_serde::decode::Error> { rmp_serde::from_slice(b) }
fn main() { black_box((read as fn(&_) -> _, other as fn(&_) -> _, map_debug::keep())); }
