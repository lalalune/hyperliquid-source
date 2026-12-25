//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x15d86b0..0x15d8722` (`114 B`, FDE index `3668`, FDE VA `0xcbb170`,
//! `CIE 0xca6ed8`, `LSDA = None`, part of #3906 `foundation`).
//!
//! Models the `LazyLock` initializer stored at `.data` `0x64f0428` (via
//! `.rela.dyn` `R_X86_64_RELATIVE`, reached through `.got` `0x64e1850` from
//! 4 sites inside FDE `4167` `0x15ed290..0x15ed954`, `base/lu.rs:310..336`):
//! - Invokes the latency observer constructor (`.got` `0x64e1020 -> 0x1548bb0`)
//!   with `(true, "tokio_spawn_forever_scheduled" @ 0x469bb4 len 0x1d,
//!   0.1f64 @ 0x4593e0)`.
//! - Stores `Some(3.0f64)` (`[rsp+0x8] = 1`, `[rsp+0x10] = 0x4008000000000000`)
//!   into the observer's `+0x0` `secondary_threshold` field.
//! - Writes unlocked lock byte `0` at `[sret+0x0]` and copies the `0x260`-byte
//!   observer into `[sret+0x8..+0x268]` via `memcpy@GLIBC_2.14` (`.got` `0x64df508`).
//!
//! All crate, type, field, and function names are descriptive placeholders
//! grounded in observed offsets, constants, and call edges, not recovered
//! private identifiers.

#![forbid(unsafe_code)]

use obs::{new_observer, LockedObserver};
use std::hint::black_box;
use std::sync::atomic::AtomicU8;

/// Reconstructed node #115 FDE `0x15d86b0..0x15d8722` (`114 B`).
#[inline(never)]
pub fn init_scheduled() -> LockedObserver {
    let mut o = new_observer(true, "tokio_spawn_forever_scheduled", 0.1);
    o.secondary_threshold = Some(3.0);
    LockedObserver {
        lock: AtomicU8::new(0),
        inner: o,
    }
}

fn main() {
    black_box(init_scheduled as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};
    use std::sync::atomic::Ordering;

    #[test]
    fn native_layouts_match_observed_sizes_and_offsets() {
        assert_eq!(size_of::<Option<f64>>(), 0x10);
        assert_eq!(size_of::<obs::Observer>(), 0x260);
        assert_eq!(align_of::<obs::Observer>(), 8);
        assert_eq!(offset_of!(obs::Observer, secondary_threshold), 0x00);
        assert_eq!(size_of::<LockedObserver>(), 0x268);
        assert_eq!(offset_of!(LockedObserver, lock), 0x00);
        assert_eq!(offset_of!(LockedObserver, inner), 0x08);
    }

    #[test]
    fn initializes_unlocked_mutex_and_secondary_threshold_3_0() {
        let locked = init_scheduled();
        assert_eq!(locked.lock.load(Ordering::Relaxed), 0);
        assert_eq!(locked.inner.secondary_threshold, Some(3.0));
        assert_eq!(3.0f64.to_bits(), 0x4008_0000_0000_0000);
    }

    #[test]
    fn passes_expected_enabled_name_and_primary_threshold_arguments() {
        let locked = init_scheduled();
        assert_eq!(locked.inner.rest[0], 1);
        assert_eq!(locked.inner.rest[1], "tokio_spawn_forever_scheduled".len() as u64);
        assert_eq!(locked.inner.rest[1], 0x1d);
        assert_eq!(f64::from_bits(locked.inner.rest[2]), 0.1);
    }

    #[test]
    fn constructor_default_secondary_threshold_is_none_before_override() {
        let raw = new_observer(true, "tokio_spawn_forever_scheduled", 0.1);
        assert_eq!(raw.secondary_threshold, None);
    }

    #[test]
    fn zero_fills_remaining_observer_words_cleanly() {
        let locked = init_scheduled();
        assert!(locked.inner.rest[3..].iter().all(|&w| w == 0));
    }
}
