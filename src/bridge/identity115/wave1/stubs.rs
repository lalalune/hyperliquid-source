#![forbid(unsafe_code)]
//! Cross-crate boundary model for the node #115 bridge identity wave 1 rebuild.
//!
//! Everything here stands for code that node #115 reaches through the GOT, i.e. code that
//! lives in another crate. Only the type layouts and the call signatures matter to the
//! compared bodies; the function bodies below are opaque placeholders and are not compared.
use core::hint::black_box;

/// Out-of-crate part of the node error destructor.
#[inline(never)]
pub fn release_error_payload(payload: &mut [u128; 6]) {
    black_box(payload);
}
