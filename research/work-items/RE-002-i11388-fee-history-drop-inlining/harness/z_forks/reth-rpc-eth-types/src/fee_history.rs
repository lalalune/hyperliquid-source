//! Follows reth's reward-percentile routine (MIT OR Apache-2.0), for node #115's private
//! `z_forks/reth-rpc-eth-types` fork, as inlined into the fee-history poll 0x2a1fd20.
//! Line and column numbers are placed where #115's Location records point:
//! 34:28 (subtraction overflow, in the out-of-line collector 0x2355610),
//! 68:13 (addition overflow) and 70:43 (bounds check).

use super::{EthApiError, Receipt, Tx};

/// Gas used and effective tip of one transaction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct TxGasAndReward {
    /// Gas used by the transaction.
    pub gas_used: u64,
    /// Effective tip of the transaction.
    pub reward: u128,
}

/// Reward percentiles of one block.
#[inline]
pub fn calculate_reward_percentiles_for_block(
    percentiles: &[f64],
    gas_used: u64,
    base_fee_per_gas: u64,
    transactions: &[Tx],
    receipts: &[Receipt],
) -> Result<Vec<u128>, EthApiError> {
    let mut transactions = transactions
        .iter()
        .zip(receipts)
        .scan(0, |previous_gas, (tx, receipt)| {
            // Convert the cumulative gas of the receipts to the gas used by each
            // transaction; the sum is taken again below in reward order.
            //
            let gas_used = receipt.cumulative_gas_used - *previous_gas;
            *previous_gas = receipt.cumulative_gas_used;

            Some(TxGasAndReward {
                gas_used,
                reward: tx.effective_tip_per_gas(base_fee_per_gas).unwrap_or_default(),
            })
        })
        .collect::<Vec<_>>();

    // Sort by reward, ascending.
    transactions.sort_by_key(|tx| tx.reward);

    // One transaction index is shared by all percentiles because they are
    // monotonically increasing.
    let mut tx_index = 0;
    let mut cumulative_gas_used = transactions.first().map(|tx| tx.gas_used).unwrap_or_default();
    let mut rewards_in_block = Vec::with_capacity(percentiles.len());
    for percentile in percentiles {
        // Empty blocks give a zero row.
        if transactions.is_empty() {
            rewards_in_block.push(0);
            continue;
        }

        let threshold = (gas_used as f64 * percentile / 100.) as u64;
        while cumulative_gas_used < threshold && tx_index < transactions.len() - 1 {
            tx_index += 1;






            cumulative_gas_used += transactions[tx_index].gas_used;
        }
        rewards_in_block.push(transactions[tx_index].reward);
    }

    Ok(rewards_in_block)
}
