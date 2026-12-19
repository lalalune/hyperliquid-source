//! RE-010 #3914: independent MIT probe for node #115 0x421a680 (names are inferred, not recovered).
use std::hint::black_box;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub [u8; 20]);

/// Twenty 0x22 bytes (target .rodata 0x450f20 and 0x451390).
pub const HYPE_SYSTEM_ADDRESS: Address = Address([0x22; 20]);

/// 0x20, eleven zero bytes, then the index as a big-endian u64.
pub fn token_system_address(index: u64) -> Address {
    let mut bytes = [0u8; 20];
    bytes[0] = 0x20;
    bytes[12..].copy_from_slice(&index.to_be_bytes());
    Address(bytes)
}

#[inline(never)]
pub fn is_system_address(address: &Address) -> bool {
    if *address == HYPE_SYSTEM_ADDRESS {
        return true;
    }
    (token_system_address(0)..token_system_address(99_999)).contains(address)
}

fn main() {
    let f: fn(&Address) -> bool = black_box(is_system_address);
    assert!(f(&HYPE_SYSTEM_ADDRESS));
    assert!(f(&token_system_address(0)));
    assert!(f(&token_system_address(99_998)));
    assert!(!f(&token_system_address(99_999)));
    assert!(!f(&Address([0x1f; 20])));
    println!("probe behavior ok");
}
