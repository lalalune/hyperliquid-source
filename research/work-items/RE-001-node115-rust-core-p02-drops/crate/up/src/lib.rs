//! Upstream probe crate (MIT), compiled with -Zshare-generics=yes by ../rustc-wrap.sh.
//! It exports `Arc<String>::drop_slow`, so the main crate calls that instance through the GOT,
//! as hl-node 115 calls the sysroot instance at 0x5a8e7c0. A build device, not node source.
use std::sync::Arc;

#[inline(never)]
pub fn release(a: Arc<String>) {
    drop(a)
}
