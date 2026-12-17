//! Independently authored reconstruction of the node #115 chain selector enum and its derived
//! `Debug` formatting.
//!
//! Observations (node #115): the formatter indexes the length table `.rodata 0x458700`
//! (`5, 7, 7, 7`) and a four-entry pointer table (`0x63fa528`, `0x64ab968`, `0x64b1120`) whose
//! entries name `"Local"`, `"Sandbox"`, `"Testnet"`, `"Mainnet"` in discriminant order 0..3.
#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}
