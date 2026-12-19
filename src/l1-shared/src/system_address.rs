//! System-address predicate of node #115 `0x421a680..0x421a732` (178 B, one `.text` FDE).
//!
//! Evidence: `research/work-items/RE-010-i3914-system-address-predicate` (constants, both bound
//! encodings, the `memcmp` GOT slot, the RELATIVE slot `0x64e7b70` its three callers load, and
//! 570 vectors executed on the target bytes by `tools/x86_115.py`).
//!
//! Observed: an address is accepted when it equals twenty `0x22` bytes (`.rodata 0x450f20` and
//! `0x451390`), or when it lies in the half-open byte-wise range from `0x20` followed by nineteen
//! zero bytes up to `0x20`, eleven zero bytes and the big-endian `u64` 99,999. Names are inferred.

use crate::Address;

/// Twenty `0x22` bytes, compared before the range test.
pub const HYPE_SYSTEM_ADDRESS: Address = [0x22; 20];

/// Exclusive upper index of the `0x20` range: the target's upper bound ends in `0x01869f`.
pub const SYSTEM_INDEX_END: u64 = 99_999;

/// `0x20`, eleven zero bytes, then `index` as a big-endian `u64` (both bounds are built this way
/// on the stack at `rsp+0x8` and `rsp+0x1c`).
pub const fn token_system_address(index: u64) -> Address {
    let mut bytes = [0u8; 20];
    bytes[0] = 0x20;
    let be = index.to_be_bytes();
    let mut i = 0;
    while i < 8 {
        bytes[12 + i] = be[i];
        i += 1;
    }
    bytes
}

/// Node #115 `0x421a680`: `HYPE_SYSTEM_ADDRESS`, or `token_system_address(0) <= a <
/// token_system_address(SYSTEM_INDEX_END)` in byte order (two `memcmp` calls; only the sign of
/// each result is used).
pub fn is_system_address(address: &Address) -> bool {
    *address == HYPE_SYSTEM_ADDRESS
        || (token_system_address(0)..token_system_address(SYSTEM_INDEX_END)).contains(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds() {
        assert!(is_system_address(&HYPE_SYSTEM_ADDRESS));
        assert!(is_system_address(&token_system_address(0)));
        assert!(is_system_address(&token_system_address(SYSTEM_INDEX_END - 1)));
        assert!(!is_system_address(&token_system_address(SYSTEM_INDEX_END)));
        assert!(!is_system_address(&token_system_address(u64::MAX)));
        let mut below = [0xff; 20];
        below[0] = 0x1f;
        assert!(!is_system_address(&below));
        let mut middle = token_system_address(5);
        middle[11] = 1;
        assert!(!is_system_address(&middle));
    }
}
