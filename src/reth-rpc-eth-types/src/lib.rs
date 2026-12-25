#![forbid(unsafe_code)]
//! Independently authored Rust reconstruction of Hyperliquid node #115
//! `z_forks/reth-rpc-eth-types` (upstream basis: `reth v2.3.0 / v2.4.1`).

pub mod fee_history;
pub mod utils;

pub use fee_history::{
    calculate_reward_percentiles_for_block, FeeHistoryEntry, FeeHistoryError,
};
pub use node115_fee_history_reward::{RewardRow, TxFields};
pub use utils::{validate_raw_tx_envelope, EthUtilsError};
