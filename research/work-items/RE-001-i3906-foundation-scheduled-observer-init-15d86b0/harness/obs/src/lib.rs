//! Clean-room `#![forbid(unsafe_code)]` support types for node #115 FDE
//! `0x15d86b0..0x15d8722` (`114 B`, FDE index `3668`, `LSDA = None`).
//!
//! Models the 608-byte (`0x260 B`) latency observer struct whose first field
//! at offset `+0x0` is `secondary_threshold: Option<f64>` (matching
//! `RE-006-i3911-transport-dec24-observer-constructor`, `0x1548bb0`), wrapped
//! in a 616-byte (`0x268 B`) locked container (`AtomicU8` unlocked byte `0`
//! at `+0x0` + 608-byte payload at `+0x8`).
//!
//! All crate, type, field, and function names are descriptive placeholders
//! grounded in observed offsets, constants, and call edges, not recovered
//! private identifiers.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::sync::atomic::AtomicU8;

/// 608-byte (`0x260 B`), 8-byte-aligned latency observer payload.
#[repr(C)]
pub struct Observer {
    pub secondary_threshold: Option<f64>,
    pub rest: [u64; 74],
}

/// 616-byte (`0x268 B`) locked wrapper (`lock = 0` at `+0x0`, `inner` at `+0x8`).
#[repr(C)]
pub struct LockedObserver {
    pub lock: AtomicU8,
    pub inner: Observer,
}

/// Out-of-line constructor stub modeling `.got` `0x64e1020 -> 0x1548bb0`.
#[inline(never)]
pub fn new_observer(enabled: bool, name: &str, primary_threshold: f64) -> Observer {
    let mut rest = [0u64; 74];
    rest[0] = enabled as u64;
    rest[1] = name.len() as u64;
    rest[2] = primary_threshold.to_bits();
    black_box(name.as_ptr());
    Observer {
        secondary_threshold: None,
        rest,
    }
}
