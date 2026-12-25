//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x421a680..0x421a732` (`178 B`, FDE index `75781`, FDE VA `0xe8adcc`,
//! `CIE 0xca6ed8`, `LSDA = None`, part of #3914 `l1-shared` / #3919 `exchange`
//! / #3924 `action-dispatch`).
//!
//! Models the system-address predicate invoked through `.got` slot `0x64e7b70`
//! (`R_X86_64_RELATIVE -> 0x421a680`) from 3 verified `FF 15` call sites
//! (`0x2c352f4`, `0x557975b`, `0x557babb`):
//! - Fast-path SIMD comparison against `[0x22; 20]` (`.rodata` `0x450f20` and
//!   `0x451390`, returning `true` immediately on match).
//! - Range membership check `(spot_system_address(0)..spot_system_address(99_999)).contains(addr)`
//!   via two `memcmp@GOT` (`0x64dfb50`) calls (`[0x20, 0..0, 0]` inclusive lower
//!   bound, `[0x20, 0..0, 0x01, 0x86, 0x9f]` exclusive upper bound).
//!
//! All crate, type, and function names are descriptive placeholders grounded
//! in observed constants, layouts, and call edges, not recovered private
//! identifiers.

#![forbid(unsafe_code)]

use base::{spot_system_address, Address};
use std::hint::black_box;

/// Reconstructed node #115 FDE `0x421a680..0x421a732` (`178 B`).
#[inline(never)]
pub fn is_system_address(addr: &Address) -> bool {
    if *addr == Address([0x22; 20]) {
        return true;
    }
    let mut lo = [0u8; 20];
    let hi = spot_system_address(99_999);
    lo[0] = 0x20;
    lo[12..20].copy_from_slice(&0u64.to_be_bytes());
    (Address(lo)..hi).contains(addr)
}

fn main() {
    black_box(is_system_address as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    #[test]
    fn address_layout_is_20_bytes_align_1() {
        assert_eq!(size_of::<Address>(), 20);
        assert_eq!(align_of::<Address>(), 1);
    }

    #[test]
    fn matches_exact_hype_system_address_and_rejects_single_bit_flips() {
        let hype = Address([0x22; 20]);
        assert!(is_system_address(&hype));
        for idx in 0..20 {
            let mut mutated = [0x22; 20];
            mutated[idx] ^= 0x01;
            assert!(!is_system_address(&Address(mutated)), "byte {idx} flip must fail");
        }
    }

    #[test]
    fn accepts_inclusive_spot_system_range_0_through_99998() {
        for token in [0u64, 1, 2, 150, 10_000, 65_535, 99_997, 99_998] {
            assert!(
                is_system_address(&spot_system_address(token)),
                "token {token} should be inside [0, 99999)"
            );
        }
    }

    #[test]
    fn rejects_exclusive_upper_bound_99999_and_above() {
        for token in [99_999u64, 100_000, 1_000_000, u64::MAX] {
            assert!(
                !is_system_address(&spot_system_address(token)),
                "token {token} must be rejected"
            );
        }
        let mut just_below_lo = [0u8; 20];
        just_below_lo[0] = 0x1f;
        just_below_lo[19] = 0xff;
        assert!(!is_system_address(&Address(just_below_lo)));
    }

    #[test]
    fn rejects_ordinary_and_nonzero_middle_byte_addresses() {
        assert!(!is_system_address(&Address([0x00; 20])));
        assert!(!is_system_address(&Address([0xff; 20])));
        let mut mid = [0u8; 20];
        mid[0] = 0x20;
        mid[11] = 0x01;
        assert!(!is_system_address(&Address(mid)));
        let mut prefix_21 = [0u8; 20];
        prefix_21[0] = 0x21;
        assert!(!is_system_address(&Address(prefix_21)));
    }
}
