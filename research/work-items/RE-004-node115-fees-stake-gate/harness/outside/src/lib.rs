//! Call boundaries outside the state crate; the bodies are placeholders.
#![forbid(unsafe_code)]
use std::{hint::black_box, panic::Location};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// `0x4524e40`: records an arithmetic overflow and returns.
#[inline(never)]
pub fn overflow(kind: u8, at: &'static Location<'static>) {
    black_box((kind, at));
}

/// `0x3c3bf50`: free stake of a user; none without an account.
#[inline(never)]
pub fn free_balance(staking: &[u64; 50], user: &[u8; 20], flag: bool) -> Option<u64> {
    black_box((staking, user, flag));
    black_box(Some(1))
}
