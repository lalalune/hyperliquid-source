//! Read-precompile input admission, kept in its own crate so that, as in
//! node 115, it is only inlined into callbacks by link-time optimisation.
//! Names are inferred; constants are the immediates observed at 0x38e3b40.
#![no_std]
#![forbid(unsafe_code)]

/// Fixed gas charged by a read precompile.
pub const BASE_GAS: u64 = 1000;
/// Gas charged per input or output byte.
pub const GAS_PER_BYTE: u64 = 33;
/// Longest admitted input in bytes.
pub const MAX_INPUT_LEN: usize = 2000;

/// The per-byte input charge, or None when the input is too long or the
/// fixed plus input charge exceeds the gas limit.
pub fn input_charge(len: usize, gas_limit: u64) -> Option<u64> {
    if len > MAX_INPUT_LEN {
        return None;
    }
    let charge = GAS_PER_BYTE * len as u64;
    if BASE_GAS + charge > gas_limit {
        return None;
    }
    Some(charge)
}
