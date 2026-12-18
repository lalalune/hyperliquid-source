// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use alt_state_decode::{L1Map, User};
#[derive(serde::Deserialize)]
pub enum StakingLink {
    Requested { staking_user: User },
    TradingUser { staking_user: User },
    StakingUser { trading_user: User },
}
/// Keeps one use of an I/O error behind a vtable in the codegen unit that holds the MessagePack readers.
/// With such a use LLVM leaves the drop glue of the error taking a pointer, as the 209-byte copy in #115 does.
pub trait Keep {
    fn keep(&self, error: std::io::Error);
}
impl<R, C: rmp_serde::config::SerializerConfig> Keep for rmp_serde::Deserializer<R, C> {
    #[inline(never)]
    fn keep(&self, error: std::io::Error) {
        std::hint::black_box(&error as &dyn std::error::Error);
    }
}
pub fn keep_error_vtable(error: std::io::Error) {
    rmp_serde::Deserializer::from_read_ref(&b""[..]).keep(error)
}
fn main() {
    black_box(sequence as *const ());
    let bytes = black_box(&[][..]);
    #[cfg(not(control))]
    black_box(keep_error_vtable as *const ());
    let _ = black_box(rmp_serde::from_slice::<L1Map<User, StakingLink>>(bytes));
}
use serde::{de::IgnoredAny, Deserializer};
fn sequence(s: &[u8]) -> Result<IgnoredAny, rmp_serde::decode::Error> {
    rmp_serde::Deserializer::from_read_ref(s).deserialize_seq(IgnoredAny)
}
