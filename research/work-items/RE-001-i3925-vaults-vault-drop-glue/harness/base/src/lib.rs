#![forbid(unsafe_code)]
//! Boundary crate for the deposit core at `0x44ae810`. The target calls it
//! through GOT slot `0x64e7bb0`, so it must live outside the matched crate.
pub mod err;
pub mod vault;

/// 20-byte account address.
pub type User = [u8; 20];
