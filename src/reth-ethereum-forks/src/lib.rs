#![forbid(unsafe_code)]
//! Independently authored Rust reconstruction of Hyperliquid node #115
//! `z_forks/reth-ethereum-forks` (target SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Covers the observed `#115` source path `src/hardforks/mod.rs`
//! (`0x5bd51a0..0x5bd5668`, `ChainHardforks::insert`, 0-line shift vs upstream
//! `reth v2.3.0 / v2.4.1`).

pub mod hardforks;

pub use hardforks::{
    ChainHardforks, EthereumHardfork, EthereumHardforks, ForkCondition, Hardfork, U256,
    HARDFORK_SET_LABEL_NODE115,
};
