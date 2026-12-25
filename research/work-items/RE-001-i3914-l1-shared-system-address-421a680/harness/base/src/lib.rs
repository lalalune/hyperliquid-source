//! Clean-room `#![forbid(unsafe_code)]` support types for node #115 FDE
//! `0x421a680..0x421a732` (`178 B`, FDE index `75781`, `LSDA = None`).
//!
//! Models the 20-byte address wrapper (`Address`) and the spot system-address
//! constructor (`spot_system_address`) that places prefix byte `0x20` at
//! index `0` and the big-endian `u64` token index at bytes `12..20`.
//!
//! All crate, type, and function names are descriptive placeholders grounded
//! in observed byte constants and call edges, not recovered private
//! identifiers.

#![forbid(unsafe_code)]

/// 20-byte address newtype with lexicographic byte ordering (`memcmp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

/// Constructs a spot system address `[0x20, 0..0, token_be_bytes]`.
pub fn spot_system_address(token: u64) -> Address {
    let mut bytes = [0u8; 20];
    bytes[0] = 0x20;
    bytes[12..].copy_from_slice(&token.to_be_bytes());
    Address(bytes)
}
