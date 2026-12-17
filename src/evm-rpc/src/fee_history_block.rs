//! Node #115 per-block `eth_feeHistory` entries and the next-block tail.
//!
//! Target: Linux x86-64 node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//! Interpreted target vectors: `research/work-items/RE-011-node115-fee-history-block-entries`.
//!
//! - Per-block body `0x2a20b22..0x2a20d0f` of the fee-history future `0x2a1fd20` pushes, for
//!   one block row (stride `0x3e0`): the base fee (`Option<u64>` at `+0x00`, `None` gives 0)
//!   as u128; `gas_used / gas_limit` (`+0x230` / `+0x228`, binary64, no zero check, so a zero
//!   gas limit gives NaN or infinity); the blob base fee (`Option<u64>` excess blob gas at
//!   `+0x20` through helper `0x14258d0` with factor 1 and update fraction `3_338_477`, `None`
//!   gives 0); and `blob_gas_used / 786432.0` (`Option<u64>` at `+0x10`, `None` gives `+0.0`).
//! - The tail `0x2a21414..0x2a21574` pushes, for the last row, the next-block base fee
//!   (`0x143e6d0`, 0 when the base fee is `None`) and the next-block blob base fee
//!   (`0x1426c40` with the Cancun blob parameters built at `0x2a2148d..0x2a214e1`, then
//!   `0x14258d0`; 0 when there is no next excess).
//!
//! The base-fee parameters of the tail come from the chain-spec lookup `0x2a212d6..0x2a21414`
//! ([`BaseFeeParamsKind::at_timestamp`]; interpreted vectors in
//! `research/work-items/RE-011-node115-fee-history-base-fee-params`). All four #115 chain specs
//! carry the constant kind [`BaseFeeParamsKind::HYPEREVM`].

use std::collections::BTreeMap;

use crate::fee_history::{select_weighted_rewards, RewardRow, BLOB_GAS_DIVISOR};

/// Update fraction of the per-block and next-block blob fee calls (`mov $0x32f0ed, %r8d`).
pub const CANCUN_BLOB_UPDATE_FRACTION: u128 = 3_338_477;
/// Factor of both blob fee calls and the `min_blob_fee` field of the tail blob parameters.
pub const MIN_BLOB_FEE: u128 = 1;
/// Blob gas per blob (`shl $0x11` in `0x1426c40`).
pub const GAS_PER_BLOB: u64 = 1 << 17;
/// `target_blob_count` (3) of the tail blob parameters times [`GAS_PER_BLOB`].
pub const CANCUN_TARGET_BLOB_GAS_PER_BLOCK: u64 = 3 * GAS_PER_BLOB;

/// The header fields the per-block body and the tail read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeaderFeeFields {
    pub base_fee_per_gas: Option<u64>,
    pub gas_used: u64,
    pub gas_limit: u64,
    pub blob_gas_used: Option<u64>,
    pub excess_blob_gas: Option<u64>,
}

/// One element of each of the four per-block result vectors.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BlockFeeEntry {
    pub base_fee_per_gas: u128,
    pub gas_used_ratio: f64,
    pub base_fee_per_blob_gas: u128,
    pub blob_gas_used_ratio: f64,
}

/// The entries the body `0x2a20b22..0x2a20d0f` pushes for one block.
pub fn block_fee_entry(header: &HeaderFeeFields) -> BlockFeeEntry {
    BlockFeeEntry {
        base_fee_per_gas: u128::from(header.base_fee_per_gas.unwrap_or(0)),
        // Both u64 values convert with one rounding (`0x2a20bba..0x2a20bf8`); no zero check.
        gas_used_ratio: header.gas_used as f64 / header.gas_limit as f64,
        base_fee_per_blob_gas: header.excess_blob_gas.map_or(0, blob_base_fee),
        blob_gas_used_ratio: header
            .blob_gas_used
            .map_or(0.0, |used| used as f64 / BLOB_GAS_DIVISOR),
    }
}

/// Blob base fee for one excess blob gas value: `fake_exponential(1, excess, 3_338_477)`.
pub fn blob_base_fee(excess_blob_gas: u64) -> u128 {
    fake_exponential(MIN_BLOB_FEE, excess_blob_gas, CANCUN_BLOB_UPDATE_FRACTION)
        .expect("the update fraction is nonzero")
}

/// `factor * e^(numerator / denominator)` by the Taylor series of helper `0x14258d0`
/// (`alloy-eips` `eip4844/mod.rs` over ruint 512-bit integers).
///
/// Each step is exact; a 512-bit overflow returns `u128::MAX` and the final quotient
/// saturates to `u128::MAX`. Returns `None` for a zero denominator, where the target panics
/// at `eip4844/mod.rs:491:5`.
///
/// The target takes a u128 numerator but builds its 512-bit numerator from the low qword
/// only (`0x1425c28..0x1425c38`); all three callers pass a zero high qword, so this model
/// takes the callers' u64 domain.
pub fn fake_exponential(factor: u128, numerator: u64, denominator: u128) -> Option<u128> {
    if denominator == 0 {
        return None;
    }
    let numerator = Wide::from_u128(u128::from(numerator));
    let denominator = Wide::from_u128(denominator);
    let one = Wide::from_u128(1);
    let mut index = one;
    let mut output = Wide::ZERO;
    // Two u128 factors cannot overflow 512 bits.
    let Some(mut accum) = Wide::from_u128(factor).checked_mul(&denominator) else {
        return Some(u128::MAX);
    };
    while !accum.is_zero() {
        let Some(sum) = output.checked_add(&accum) else {
            return Some(u128::MAX);
        };
        output = sum;
        let (Some(product), Some(divisor)) = (
            accum.checked_mul(&numerator),
            denominator.checked_mul(&index),
        ) else {
            return Some(u128::MAX);
        };
        accum = product.div(&divisor);
        let Some(next) = index.checked_add(&one) else {
            return Some(u128::MAX);
        };
        index = next;
    }
    Some(output.div(&denominator).saturating_u128())
}

/// Base-fee parameters passed to `0x143e6d0` (u128 pairs in RCX:R8 and R10:R9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseFeeParams {
    pub max_change_denominator: u128,
    pub elasticity_multiplier: u128,
}

impl BaseFeeParams {
    /// (8, 2): the chain-spec lookup's value for an empty per-fork list (`0x2a21300`,
    /// `0x2a21306`; the same pair at `0x2a21409`/`0x2a2140e` is taken only when the length
    /// re-read at `0x2a213d3` is zero). `ChainSpecBuilder::build` `0x5bccf90` stores the same
    /// pair as its constant kind (`0x5bcd5e0`, `0x5bcd5f5`).
    pub const FALLBACK: Self = Self {
        max_change_denominator: 8,
        elasticity_multiplier: 2,
    };
}

/// Activation condition of a hardfork in the chain spec's fork map (the `BTreeMap` that
/// `0x2692260` searches by hardfork name), as the base-fee lookup reads it: the qword tag at
/// `+0x00` of the 0x38-byte value and, for tag 4, the u64 at `+0x08`. Variant names are
/// inferred: the shared chain-spec constructor path inserts Paris with tag 0 and Shanghai and
/// Cancun with tag 4 and value 0, where `ChainSpecBuilder` inserts `TTD` and `Timestamp(0)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkCondition {
    /// Tags 0 (`fork_block` absent) and 1 (present).
    Ttd { fork_block: Option<u64> },
    /// Tag 2.
    Block(u64),
    /// Tag 4.
    Timestamp(u64),
    /// Tag 5.
    Never,
}

impl ForkCondition {
    /// The only activation the lookup tests (`0x2a2137e..0x2a21398`): tag 4 with
    /// `timestamp >= activation`. Other tags are inactive, as is a fork missing from the map
    /// (tag 6 from `0x2692260`).
    pub fn active_at_timestamp(&self, timestamp: u64) -> bool {
        matches!(*self, Self::Timestamp(activation) if timestamp >= activation)
    }
}

/// Base-fee parameter kind of a chain spec. Offsets are from the `Arc` allocation the lookup
/// holds in RBX, whose chain spec starts at `+0x10`: dword tag at `+0x6f0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseFeeParamsKind {
    /// Tag 0 (the lookup takes this path for any tag other than 1): parameters at `+0x700`
    /// (RCX:R8) and `+0x710` (R10:R9).
    Constant(BaseFeeParams),
    /// Tag 1: `(hardfork name, parameters)` in list order (pointer `+0x700`, length `+0x708`;
    /// 0x30-byte elements holding the boxed hardfork and the two u128 parameters).
    Variable(Vec<(String, BaseFeeParams)>),
}

impl BaseFeeParamsKind {
    /// The kind of all four #115 chain specs (chain IDs 996..999). The shared constructor
    /// `0x4345010` builds each through `ChainSpecBuilder::build` `0x5bccf90`, whose default
    /// stores tag 0 with (8, 2) at `0x5bcd5bb..0x5bcd5f5` and copies them to the output at
    /// `0x5bcd807..0x5bcd815`.
    pub const HYPEREVM: Self = Self::Constant(BaseFeeParams::FALLBACK);

    /// The lookup `0x2a212d6..0x2a21414`. A constant kind returns its parameters. A variable
    /// kind returns the last entry whose fork is active at `timestamp` (the list is searched
    /// in reverse), otherwise the first entry, or [`BaseFeeParams::FALLBACK`] for an empty list.
    pub fn at_timestamp(
        &self,
        forks: &BTreeMap<String, ForkCondition>,
        timestamp: u64,
    ) -> BaseFeeParams {
        match self {
            Self::Constant(params) => *params,
            Self::Variable(entries) => entries
                .iter()
                .rev()
                .find(|(name, _)| {
                    forks
                        .get(name)
                        .is_some_and(|condition| condition.active_at_timestamp(timestamp))
                })
                .or_else(|| entries.first())
                .map_or(BaseFeeParams::FALLBACK, |(_, params)| *params),
        }
    }
}

/// Native panics of the tail; the target unwinds at these `alloy-eips` Locations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailPanic {
    /// `eip1559/helpers.rs:125:13`: the increased base fee overflows u64.
    NextBaseFeeAddOverflow,
    /// `eip1559/helpers.rs:130:27` (increase) or `139:23` (decrease): gas target times the
    /// change denominator overflows u128.
    NextBaseFeeMulOverflow,
    /// `eip7840.rs:138:36`: excess blob gas plus blob gas used overflows u64.
    NextExcessAddOverflow,
}

/// Next-block base fee of `0x143e6d0`.
pub fn calc_next_block_base_fee(
    gas_used: u64,
    gas_limit: u64,
    base_fee: u64,
    params: BaseFeeParams,
) -> Result<u64, TailPanic> {
    if params.max_change_denominator == 0 || params.elasticity_multiplier == 0 {
        return Ok(base_fee);
    }
    // u128 division; a limit below the multiplier (zero target) keeps the base fee.
    let target = u128::from(gas_limit) / params.elasticity_multiplier;
    if target == 0 {
        return Ok(base_fee);
    }
    let target_gas = target as u64;
    let scale = target
        .checked_mul(params.max_change_denominator)
        .ok_or(TailPanic::NextBaseFeeMulOverflow);
    match gas_used.cmp(&target_gas) {
        core::cmp::Ordering::Equal => Ok(base_fee),
        core::cmp::Ordering::Greater => {
            let change = u128::from(gas_used - target_gas) * u128::from(base_fee) / scale?;
            // max(1, change) narrowed to its low qword.
            base_fee
                .checked_add(change.max(1) as u64)
                .ok_or(TailPanic::NextBaseFeeAddOverflow)
        }
        core::cmp::Ordering::Less => {
            let change = u128::from(target_gas - gas_used) * u128::from(base_fee) / scale?;
            Ok(base_fee.saturating_sub(change as u64))
        }
    }
}

/// Next excess blob gas of `0x1426c40` for the tail's Cancun parameters.
///
/// `None` unless excess blob gas, blob gas used and base fee are all present. The
/// EIP-7918 branch needs a nonzero `blob_base_cost`; the tail passes 0, so it is closed.
pub fn next_block_excess_blob_gas(header: &HeaderFeeFields) -> Result<Option<u64>, TailPanic> {
    let (Some(excess), Some(used), Some(_)) = (
        header.excess_blob_gas,
        header.blob_gas_used,
        header.base_fee_per_gas,
    ) else {
        return Ok(None);
    };
    let next = excess
        .checked_add(used)
        .ok_or(TailPanic::NextExcessAddOverflow)?;
    Ok(Some(next.saturating_sub(CANCUN_TARGET_BLOB_GAS_PER_BLOCK)))
}

/// The two entries the tail pushes after the last block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NextBlockFees {
    pub base_fee_per_gas: u128,
    pub base_fee_per_blob_gas: u128,
}

/// Next-block base fee and blob base fee of the tail `0x2a21414..0x2a21574`, in target order.
pub fn next_block_fees(
    last: &HeaderFeeFields,
    params: BaseFeeParams,
) -> Result<NextBlockFees, TailPanic> {
    let base_fee_per_gas = match last.base_fee_per_gas {
        Some(base_fee) => {
            calc_next_block_base_fee(last.gas_used, last.gas_limit, base_fee, params)?
        }
        None => 0,
    };
    let base_fee_per_blob_gas = next_block_excess_blob_gas(last)?.map_or(0, blob_base_fee);
    Ok(NextBlockFees {
        base_fee_per_gas: u128::from(base_fee_per_gas),
        base_fee_per_blob_gas,
    })
}

/// Fee fields of one transaction row read by the reward-row constructor `0x2355610`
/// (raw offsets `0x00`, `0x40`, `0x50`, `0x60`). Variant names for `prefix` values are not
/// established; see `RE-011-node115-fee-history-reward-source`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RewardTxFields {
    pub prefix: u128,
    pub zero_cap: u128,
    pub other_cap: u128,
    pub priority_cap: u128,
}

/// Native panic of the reward window: the checked cumulative-gas subtraction at
/// `z_forks/reth-rpc-eth-types/src/fee_history.rs:34:28` for zipped row `index`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CumulativeGasUnderflow {
    pub index: usize,
}

/// Reward percentiles of one block as composed in `0x2a20d80..0x2a210d0`
/// (`RE-011-node115-fee-history-reward-emulation`).
///
/// Rows come from the zipped prefix of transactions and receipts. Each cap is the zero-prefix
/// cap when `prefix == 0`, otherwise the other cap; the reward is the cap minus the base fee,
/// saturating at zero, limited by the priority cap from prefix 2. Rows are ordered by reward
/// and selected against the last receipt's cumulative gas (0 without receipts). Ties may be
/// ordered differently from the target's sorts; the selected rewards do not depend on that.
pub fn block_reward_percentiles(
    tx: &[RewardTxFields],
    cumulative: &[u64],
    base_fee: u64,
    percentiles: &[f64],
) -> Result<Vec<u128>, CumulativeGasUnderflow> {
    let mut rows = Vec::with_capacity(tx.len().min(cumulative.len()));
    let mut previous = 0u64;
    for (index, (item, &current)) in tx.iter().zip(cumulative).enumerate() {
        let cap = if item.prefix == 0 {
            item.zero_cap
        } else {
            item.other_cap
        };
        let tip = cap.saturating_sub(u128::from(base_fee));
        let effective_priority_fee = if item.prefix < 2 {
            tip
        } else {
            tip.min(item.priority_cap)
        };
        let gas_used = current
            .checked_sub(previous)
            .ok_or(CumulativeGasUnderflow { index })?;
        rows.push(RewardRow {
            effective_priority_fee,
            gas_used,
        });
        previous = current;
    }
    rows.sort_by_key(|row| row.effective_priority_fee);
    let total = cumulative.last().copied().unwrap_or(0);
    // The row weights telescope to the last zipped cumulative value, so their partial sums
    // cannot overflow u64 (the target's `0x2a21087` add check is never reached).
    Ok(select_weighted_rewards(&rows, total, percentiles)
        .expect("row weights telescope to a u64 cumulative value"))
}

/// Little-endian 512-bit unsigned integer for the helper's series.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Wide([u64; 8]);

impl Wide {
    const ZERO: Self = Self([0; 8]);

    fn from_u128(value: u128) -> Self {
        let mut limbs = [0; 8];
        limbs[0] = value as u64;
        limbs[1] = (value >> 64) as u64;
        Self(limbs)
    }

    fn is_zero(&self) -> bool {
        self.0.iter().all(|&limb| limb == 0)
    }

    fn checked_add(&self, other: &Self) -> Option<Self> {
        let mut out = [0; 8];
        let mut carry = false;
        for (index, slot) in out.iter_mut().enumerate() {
            let (sum, first) = self.0[index].overflowing_add(other.0[index]);
            let (sum, second) = sum.overflowing_add(u64::from(carry));
            *slot = sum;
            carry = first || second;
        }
        (!carry).then_some(Self(out))
    }

    fn checked_mul(&self, other: &Self) -> Option<Self> {
        let mut out = [0u64; 16];
        for (i, &left) in self.0.iter().enumerate() {
            if left == 0 {
                continue;
            }
            let mut carry = 0u128;
            for (j, &right) in other.0.iter().enumerate() {
                let term = u128::from(left) * u128::from(right) + u128::from(out[i + j]) + carry;
                out[i + j] = term as u64;
                carry = term >> 64;
            }
            out[i + 8] = carry as u64;
        }
        if out[8..].iter().any(|&limb| limb != 0) {
            return None;
        }
        let mut limbs = [0; 8];
        limbs.copy_from_slice(&out[..8]);
        Some(Self(limbs))
    }

    fn bit_len(&self) -> usize {
        (0..8)
            .rev()
            .find(|&index| self.0[index] != 0)
            .map_or(0, |index| {
                64 * index + 64 - self.0[index].leading_zeros() as usize
            })
    }

    fn not_less(&self, other: &Self) -> bool {
        for index in (0..8).rev() {
            if self.0[index] != other.0[index] {
                return self.0[index] > other.0[index];
            }
        }
        true
    }

    /// Floor division by a nonzero divisor (restoring binary long division).
    fn div(&self, divisor: &Self) -> Self {
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        for bit in (0..self.bit_len()).rev() {
            let mut carry = (self.0[bit / 64] >> (bit % 64)) & 1;
            for limb in remainder.0.iter_mut() {
                let out = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = out;
            }
            if carry == 1 || remainder.not_less(divisor) {
                let mut borrow = false;
                for (index, limb) in remainder.0.iter_mut().enumerate() {
                    let (diff, first) = limb.overflowing_sub(divisor.0[index]);
                    let (diff, second) = diff.overflowing_sub(u64::from(borrow));
                    *limb = diff;
                    borrow = first || second;
                }
                quotient.0[bit / 64] |= 1 << (bit % 64);
            }
        }
        quotient
    }

    fn saturating_u128(&self) -> u128 {
        if self.0[2..].iter().any(|&limb| limb != 0) {
            u128::MAX
        } else {
            u128::from(self.0[0]) | (u128::from(self.0[1]) << 64)
        }
    }
}
