//! Upstream crate that owns the shared byte buffer, so its slow release is an imported function downstream. MIT.
use std::sync::Arc;

pub type Bytes = Arc<Vec<u8>>;

#[inline(never)]
pub fn release(bytes: Bytes) {
    drop(bytes)
}
