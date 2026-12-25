//! Restart worker dispatch, Linux #115. No native pointer dereference.
use std::num::NonZeroU64;

/// Read one kind byte at the supplied synthetic address only for
/// pointer-backed errors. The high word of an inline kind is not a u8.
pub fn report_failure(
    error: NonZeroU64,
    workers: u64,
    read_kind: impl FnOnce(u64) -> u8,
) -> Result<(), NonZeroU64> {
    let word = error.get();
    let transient = match word & 3 {
        0 => read_kind(word + 16) == 13,
        1 => read_kind(word + 15) == 13,
        2 => word >> 32 == 11,
        _ => word >> 32 == 13,
    };
    if transient && workers != 0 {
        Ok(())
    } else {
        Err(error)
    }
}

/// The successful tag may leave arbitrary bits in the second register.
/// Shutdown uses the other tag with a zero payload.
pub fn diagnostic(tag: u8, payload: u64) -> Option<NonZeroU64> {
    if tag & 1 == 0 {
        None
    } else {
        NonZeroU64::new(payload)
    }
}
