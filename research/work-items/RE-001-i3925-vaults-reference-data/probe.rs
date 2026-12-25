//! Two objects that the vaults functions of node #115 read, written as Rust source. data.py looks them up by name.
#![crate_type = "lib"]

/// What serde calls the type in an error message: read by 0x292cfd0.
#[unsafe(no_mangle)]
pub static T_ENUM_SPOT_MODE: [u8; 18] = *b"enum VaultSpotMode";
/// The input that serde expected: read by 0x402c950.
#[unsafe(no_mangle)]
pub static R_OWNERSHIP_2: &str = "struct Ownership with 2 elements";
