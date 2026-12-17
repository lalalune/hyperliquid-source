#![forbid(unsafe_code)]
//! Clean-room reconstruction of the node #115 `l1/src/wire_qty.rs:29:48` helper
//! at `0x41c57f0` (915 B complete `.eh_frame` FDE, with LSDA).
//!
//! Observed in the target: a non-negative check on the incoming 64-bit value that
//! panics through `core::result::unwrap_failed` with the 43-byte
//! `Result::unwrap()` message and Location `l1/src/wire_qty.rs:29:48`; an
//! eight-step unrolled rust_decimal `normalize` from scale 8 (flags `0x80000`
//! down to `0x10000`); a `String` built through
//! `<rust_decimal::Decimal as Display>::fmt` with the 55-byte `ToString` panic
//! (Location `alloc/src/string.rs:2916:14`); and a jemalloc `sdallocx` unwind drop.
//! MIT.

use rust_decimal::Decimal;

/// Render a non-negative 1e-8 fixed-point quantity as its normalized decimal text.
#[inline(never)]
pub fn wire_qty_to_string(raw: u64) -> String {
    let raw: i64 = raw.try_into().unwrap();
    Decimal::new(raw, 8).normalize().to_string()
}
