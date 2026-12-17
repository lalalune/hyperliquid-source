//! Opaque call boundary for the node #115 spot balance guard reconstruction.
//!
//! These bodies are placeholders, not reconstructions. They exist so that the
//! reconstructed callers emit a call through the GOT, as node #115 does for
//! callees that live outside the caller's codegen unit.
#![forbid(unsafe_code)]

use core::hint::black_box;

/// Stand-in for the caller-located invariant reporter reached through GOT slot
/// `0x64e4ea8` in node #115. Only the call shape (one zero integer argument and
/// an implicit caller `Location`) is established.
#[inline(never)]
#[track_caller]
pub fn report_invariant(kind: u32) {
    black_box((kind, core::panic::Location::caller()));
}
