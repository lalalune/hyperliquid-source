#![forbid(unsafe_code)]
//! Independently authored Rust reconstruction of Hyperliquid node #115
//! `z_forks/reth-chainspec` (target SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Covers the observed `#115` source path `src/spec.rs`
//! (`0x5bccf90..0x5bcd9e5` `ChainSpecBuilder::build` and
//! `0x5bcd9f0..0x5bce4c1` `make_genesis_header`).

pub mod spec;

pub use reth_ethereum_forks::{
    ChainHardforks, EthereumHardfork, EthereumHardforks, ForkCondition, Hardfork, U256,
    HARDFORK_SET_LABEL_NODE115,
};
pub use spec::{
    make_genesis_header, ChainSpec, ChainSpecBuilder, Genesis, GenesisHeader, SealedHeader,
    EMPTY_OMMER_ROOT_HASH, EMPTY_REQUESTS_HASH, EMPTY_ROOT_HASH,
};
