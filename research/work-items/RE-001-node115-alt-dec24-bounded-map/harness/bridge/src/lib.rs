//! Keys and payloads that a crate below the map crate already uses.
use std::collections::VecDeque;
use std::sync::Arc;
pub type Digest = [u8; 32];
#[inline(never)]
pub fn queue(ring: &mut VecDeque<Digest>, key: Digest) { ring.push_back(key) }
#[inline(never)]
pub fn release(value: Arc<Vec<u8>>) { drop(value) }
