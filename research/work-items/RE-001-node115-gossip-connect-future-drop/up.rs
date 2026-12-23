//! Upstream crate built with -Zshare-generics=yes: exports Arc<A>::drop_slow and Arc<B>::drop_slow (MIT).
use std::sync::Arc;
pub struct HA(pub [u64; 3]);
pub struct HB(pub [u64; 5]);
#[inline(never)]
pub fn release_a(a: Arc<HA>) { drop(a) }
#[inline(never)]
pub fn release_b(b: Arc<HB>) { drop(b) }
