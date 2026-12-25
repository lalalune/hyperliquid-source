// SPDX-License-Identifier: MIT
//! Upstream crate of the shared handle. share-generics.sh builds it with -Zshare-generics=yes (a build device), so
//! the harness reuses its Arc<Shared>::drop_slow and calls it through the GOT, as node 115 does with 0x15c33c0.
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

/// The counter the task drop increments sits at +0x50 of the object the handle points to.
#[repr(C)]
pub struct Counters {
    pub other: [u64; 10],
    pub dropped: AtomicU64,
}

/// The handle data holds that pointer at +0x20.
#[repr(C)]
pub struct Shared {
    pub head: [u64; 4],
    pub counters: &'static Counters,
}

#[inline(never)]
pub fn release(shared: Arc<Shared>) {
    drop(shared)
}
