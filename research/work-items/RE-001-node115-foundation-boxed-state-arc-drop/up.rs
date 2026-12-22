//! Upstream crate built with -Zshare-generics=yes: exports Arc<AtomicU64>::drop_slow (MIT).
use std::sync::{Arc, atomic::AtomicU64};
#[inline(never)]
pub fn release(a: Arc<AtomicU64>) {
    drop(a)
}
