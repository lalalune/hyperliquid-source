//! Fresh suffix (0x1564620), stand-in body.
use std::hash::{BuildHasher, RandomState};

#[inline(never)]
pub fn fresh_suffix() -> u64 {
    RandomState::new().hash_one(format!("{}", crate::clock::utc_now()))
}
