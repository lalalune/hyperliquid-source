//! Selected fee-history reward row and ordered-percentile arithmetic.
//!
//! Rows supplied to [`select_ordered`] must already be in the caller's
//! established order and its total is independent of their weights.
//! [`block_rewards`] composes construction, reward ordering and the native
//! total for one block. This models no receipt clone, RPC schema, allocator
//! failure, native panic or runtime ABI.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::vec::Vec;

/// Raw fields at offsets 0, 0x40, 0x50 and 0x60 of one transaction row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxFields {
    pub prefix: u128,
    pub zero_cap: u128,
    pub other_cap: u128,
    pub priority_cap: u128,
}

/// Logical active fields of one native 32-byte reward row; padding omitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RewardRow {
    pub reward: u128,
    pub gas: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CumulativeUnderflow {
    pub index: usize,
}

/// Construct the zipped prefix, with the observed caller's zero initial gas.
/// Native underflow reaches a panic path; this owned API returns its index.
pub fn build_reward_rows(
    tx: &[TxFields],
    cumulative: &[u64],
    base_fee: u64,
) -> Result<Vec<RewardRow>, CumulativeUnderflow> {
    let mut rows = Vec::with_capacity(core::cmp::min(tx.len(), cumulative.len()));
    let mut previous = 0u64;
    for (index, (item, &current)) in tx.iter().zip(cumulative).enumerate() {
        let cap = if item.prefix == 0 {
            item.zero_cap
        } else {
            item.other_cap
        };
        let difference = cap.saturating_sub(u128::from(base_fee));
        let reward = if item.prefix < 2 {
            difference
        } else {
            difference.min(item.priority_cap)
        };
        let gas = current
            .checked_sub(previous)
            .ok_or(CumulativeUnderflow { index })?;
        rows.push(RewardRow { reward, gas });
        previous = current;
    }
    Ok(rows)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WeightOverflow {
    pub index: usize,
}

/// Select from rows already ordered by the caller, keeping a forward-only cursor.
/// The native cumulative overflow is a failure path; this owned API returns it.
/// Floating operations assume binary64 round-to-nearest/ties-to-even.
pub fn select_ordered(
    rows: &[RewardRow],
    percentiles: &[f64],
    total: u64,
) -> Result<Vec<u128>, WeightOverflow> {
    let mut out = Vec::with_capacity(percentiles.len());
    let Some(first) = rows.first() else {
        out.resize(percentiles.len(), 0);
        return Ok(out);
    };
    let mut cursor = 0usize;
    let mut accumulated = first.gas;
    for &percentile in percentiles {
        let threshold = ((percentile * total as f64) / 100.0) as u64;
        while accumulated < threshold && cursor < rows.len() - 1 {
            cursor += 1;
            accumulated = accumulated
                .checked_add(rows[cursor].gas)
                .ok_or(WeightOverflow { index: cursor })?;
        }
        out.push(rows[cursor].reward);
    }
    Ok(out)
}

/// Failure of [`block_rewards`]: the native code panics at the matching
/// `fee_history.rs` Location instead of returning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockRewardError {
    /// `fee_history.rs:34:28`, checked subtraction of cumulative gas.
    CumulativeUnderflow(CumulativeUnderflow),
    /// `fee_history.rs:68:13`, checked weight addition. Rows built by
    /// [`build_reward_rows`] telescope to the last zipped cumulative value,
    /// so this path is not reached through [`block_rewards`].
    WeightOverflow(WeightOverflow),
}

/// Reward percentiles of one block, as composed inside the #115 fee-history
/// future between `0x2a20d80` and `0x2a210d0`.
///
/// Rows are built from the zipped prefix, ordered by ascending reward, and
/// selected against the cumulative gas of the **last receipt of the whole
/// receipt list** (zero for no receipts), not the zipped prefix.
/// The target orders 2..=20 rows by insertion sort `0x26ce540` and longer
/// slices through `0x57e6000`; reward ties may come out in another order than
/// here. Equal-reward rows only move weight inside their group, so group
/// boundary sums and every selected reward are unchanged.
pub fn block_rewards(
    tx: &[TxFields],
    cumulative: &[u64],
    base_fee: u64,
    percentiles: &[f64],
) -> Result<Vec<u128>, BlockRewardError> {
    let mut rows = build_reward_rows(tx, cumulative, base_fee)
        .map_err(BlockRewardError::CumulativeUnderflow)?;
    rows.sort_unstable_by_key(|row| row.reward);
    let total = cumulative.last().copied().unwrap_or(0);
    select_ordered(&rows, percentiles, total).map_err(BlockRewardError::WeightOverflow)
}
