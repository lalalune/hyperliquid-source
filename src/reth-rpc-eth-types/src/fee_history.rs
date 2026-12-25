//! Reconstructed `z_forks/reth-rpc-eth-types/src/fee_history.rs`
//! (synchronous `calculate_reward_percentiles_for_block` retained after
//! stripping upstream `FeeHistoryCache`).

use node115_fee_history_reward::{
    build_reward_rows, select_ordered, CumulativeUnderflow, TxFields, WeightOverflow,
};
use std::fmt;

/// Error returned by synchronous fee-history reward percentile calculation.
#[derive(Clone, Debug, PartialEq)]
pub enum FeeHistoryError {
    InvalidRewardPercentile(f64),
    CumulativeGasUnderflow { tx_index: usize },
    WeightSumOverflow { row_index: usize },
}

impl fmt::Display for FeeHistoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRewardPercentile(p) => {
                write!(f, "invalid reward percentile {p}: must be finite and in 0.0..=100.0")
            }
            Self::CumulativeGasUnderflow { tx_index } => {
                write!(f, "cumulative gas used underflow at transaction index {tx_index}")
            }
            Self::WeightSumOverflow { row_index } => {
                write!(f, "gas weight sum overflow at sorted row index {row_index}")
            }
        }
    }
}

impl std::error::Error for FeeHistoryError {}

impl From<CumulativeUnderflow> for FeeHistoryError {
    fn from(value: CumulativeUnderflow) -> Self {
        Self::CumulativeGasUnderflow {
            tx_index: value.index,
        }
    }
}

impl From<WeightOverflow> for FeeHistoryError {
    fn from(value: WeightOverflow) -> Self {
        Self::WeightSumOverflow {
            row_index: value.index,
        }
    }
}

/// Single-block fee-history entry retained from upstream `reth-rpc-eth-types`.
#[derive(Clone, Debug, PartialEq)]
pub struct FeeHistoryEntry {
    pub base_fee_per_gas: u64,
    pub next_block_base_fee: u64,
    pub blob_base_fee_per_gas: u128,
    pub next_block_blob_base_fee: u128,
    pub gas_used_ratio: f64,
    pub blob_gas_used_ratio: f64,
    pub rewards: Vec<u128>,
}

/// Synchronous `#115` `calculate_reward_percentiles_for_block` backed by the
/// target-verified `node115-fee-history-reward` construction and selection stages.
pub fn calculate_reward_percentiles_for_block(
    reward_percentiles: &[f64],
    gas_used: u64,
    base_fee_per_gas: u64,
    transactions: &[TxFields],
    cumulative_gas_used: &[u64],
) -> Result<Option<Vec<u128>>, FeeHistoryError> {
    if reward_percentiles.is_empty() {
        return Ok(None);
    }
    for &p in reward_percentiles {
        if !p.is_finite() || !(0.0..=100.0).contains(&p) {
            return Err(FeeHistoryError::InvalidRewardPercentile(p));
        }
    }

    let mut rows = build_reward_rows(transactions, cumulative_gas_used, base_fee_per_gas)?;
    rows.sort_unstable_by_key(|row| row.reward);
    let selected = select_ordered(&rows, reward_percentiles, gas_used)?;
    Ok(Some(selected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_percentiles_returns_none() {
        let got = calculate_reward_percentiles_for_block(&[], 0, 10, &[], &[]).unwrap();
        assert_eq!(got, None);
    }

    #[test]
    fn empty_block_returns_zero_rewards() {
        let got = calculate_reward_percentiles_for_block(&[10.0, 50.0, 90.0], 0, 100, &[], &[])
            .unwrap()
            .unwrap();
        assert_eq!(got, vec![0, 0, 0]);
    }

    #[test]
    fn sorts_by_effective_reward_and_selects_weighted_percentiles() {
        // Tx 0: legacy (prefix=0), cap=150, base=100 -> reward=50, gas=21_000
        // Tx 1: EIP-1559 (prefix=2), cap=200, priority=10, base=100 -> reward=10, gas=79_000
        let txs = [
            TxFields {
                prefix: 0,
                zero_cap: 150,
                other_cap: 0,
                priority_cap: 0,
            },
            TxFields {
                prefix: 2,
                zero_cap: 0,
                other_cap: 200,
                priority_cap: 10,
            },
        ];
        let cum_gas = [21_000u64, 100_000u64];
        let rewards = calculate_reward_percentiles_for_block(
            &[10.0, 79.0, 80.0, 100.0],
            100_000,
            100,
            &txs,
            &cum_gas,
        )
        .unwrap()
        .unwrap();
        assert_eq!(rewards, vec![10, 10, 50, 50]);
    }

    #[test]
    fn rejects_invalid_percentile_and_cumulative_underflow() {
        assert_eq!(
            calculate_reward_percentiles_for_block(&[101.0], 100, 10, &[], &[]),
            Err(FeeHistoryError::InvalidRewardPercentile(101.0))
        );
        let txs = [
            TxFields { prefix: 0, zero_cap: 20, other_cap: 0, priority_cap: 0 },
            TxFields { prefix: 0, zero_cap: 30, other_cap: 0, priority_cap: 0 },
        ];
        assert_eq!(
            calculate_reward_percentiles_for_block(&[50.0], 100, 10, &txs, &[50_000, 40_000]),
            Err(FeeHistoryError::CumulativeGasUnderflow { tx_index: 1 })
        );
    }
}
