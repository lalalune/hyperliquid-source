//! Cross-crate call boundaries for `RE-012-i3927-node-runtime-profiled-mutex-wave1`.
#![forbid(unsafe_code)]

use std::num::NonZeroUsize;
use std::sync::Arc;

#[inline(never)]
pub fn sample_one_in(divisor: NonZeroUsize) -> bool {
    let n = std::hint::black_box(divisor.get());
    assert!(n != 999);
    n == 1
}

/// Cross-crate payload stand-in for `0x4fbc5a0` (`Arc::drop_slow` via GOT).
pub struct OpaqueA(pub [u64; 8]);
impl Drop for OpaqueA {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(std::hint::black_box(self.0[0]) != 0xdead);
    }
}

/// Cross-crate payload stand-in for `0x2a35190` (`Arc::drop_slow` via GOT).
pub struct OpaqueB(pub [u64; 6]);
impl Drop for OpaqueB {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(std::hint::black_box(self.0[0]) != 0xbeef);
    }
}

pub fn keep_arc_drops(a: Arc<OpaqueA>, b: Arc<OpaqueB>) {
    drop(a);
    drop(b);
}
