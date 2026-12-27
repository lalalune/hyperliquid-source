//! Follows reth's `fee_history` (rpc-eth-api, helpers/fee.rs, MIT OR Apache-2.0): the node #115 coroutine in
//! `evm_rpc/src/reth_rpc_helpers_copied.rs` (Location line 36, column 29; `expect`
//! at line 145, column 54). Blank lines only keep the Location line numbers of #115.

use super::evm_rpc::blocks_range;
use super::fee_history::calculate_reward_percentiles_for_block;
use super::{
    block_number, chain_spec, BlobParams, BlockNumberOrTag, Ctx, EthApiError, Ext, FeeHistory, HlErr, Receipt,
};

/// Most percentiles a request may name.
pub const MAX_REWARD_PERCENTILE_COUNT: u64 = 100;
/// Most blocks one request covers.
pub const MAX_FEE_HISTORY: u64 = 5;

pub(crate) async fn fee_history(
    ctx: &Ctx,
    ext: &Ext,
    mut block_count: u64,
    mut newest_block: BlockNumberOrTag,
    reward_percentiles: Option<Vec<f64>>,
) -> Result<FeeHistory, HlErr>













                            {
    if block_count == 0 {
        return Ok(FeeHistory::default());
    }

    if let Some(percentiles) = &reward_percentiles {
        if percentiles.len() as u64 > MAX_REWARD_PERCENTILE_COUNT {
            return Err(EthApiError::InvalidRewardPercentiles.into());
        }
        if percentiles.windows(2).any(|w| w[0] > w[1] || w[0] > 100.) {
            return Err(EthApiError::InvalidRewardPercentiles.into());
        }
    }

    if block_count > MAX_FEE_HISTORY {
        block_count = MAX_FEE_HISTORY;
    }

    if newest_block.is_pending() {
        newest_block = BlockNumberOrTag::Latest;
        block_count = block_count.saturating_sub(1);
    }

    let end_block = match newest_block {
        BlockNumberOrTag::Number(n) => n,
        _ => block_number(ctx).map_err(|_| EthApiError::HeaderNotFound(newest_block.into()))?,
    };

    let end_block_plus = end_block.checked_add(1).ok_or(EthApiError::InvalidBlockRange)?;
    if end_block_plus < block_count {
        block_count = end_block_plus;
    }
    let start_block = end_block_plus - block_count;

    let mut base_fee_per_gas: Vec<u128> = Vec::new();
    let mut gas_used_ratio: Vec<f64> = Vec::new();
    let mut base_fee_per_blob_gas: Vec<u128> = Vec::new();
    let mut blob_gas_used_ratio: Vec<f64> = Vec::new();
    let mut rewards: Vec<Vec<u128>> = Vec::new();

    let headers = blocks_range(ctx, ext, start_block, end_block).await?;
    if headers.len() as u64 != block_count {
        return Err(EthApiError::InvalidBlockRange.into());
    }

    for header in &headers {
        base_fee_per_gas.push(header.header.base_fee_per_gas.unwrap_or_default() as u128);
        gas_used_ratio.push(header.header.gas_used as f64 / header.header.gas_limit as f64);

        let blob_params = BlobParams::cancun();
        base_fee_per_blob_gas.push(header.header.blob_fee(blob_params).unwrap_or_default());
        blob_gas_used_ratio.push(
            header.header.blob_gas_used.unwrap_or_default() as f64 / blob_params.max_blob_gas_per_block() as f64,
        );

        if let Some(percentiles) = &reward_percentiles {
            let receipts: Vec<Receipt> = header.receipts.iter().cloned().collect();
            let gas_used = receipts.last().map(|r| r.cumulative_gas_used).unwrap_or_default();
            rewards.push(
                calculate_reward_percentiles_for_block(
                    percentiles,
                    gas_used,
                    header.header.base_fee_per_gas.unwrap_or_default(),
                    &header.transactions,
                    &receipts,
                )
                .unwrap_or_default(),
            );
        }
    }







































    let last_header = &headers.last()               .expect("is present").header;
    let spec = chain_spec(ctx.chain);
    base_fee_per_gas.push(
        last_header
            .next_block_base_fee(spec.base_fee_params_at_timestamp(last_header.timestamp))
            .unwrap_or_default() as u128,
    );
    base_fee_per_blob_gas.push(last_header.maybe_next_block_blob_fee(Some(BlobParams::cancun())).unwrap_or_default());

    Ok(FeeHistory {
        base_fee_per_gas,
        gas_used_ratio,
        base_fee_per_blob_gas,
        blob_gas_used_ratio,
        oldest_block: start_block,
        reward: reward_percentiles.map(|_| rewards),
    })
}
