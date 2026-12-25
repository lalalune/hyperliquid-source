//! Logical collection caller for node115_funding_rate.
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use node115_funding_rate::{Config, rate};

/// Logical fields of the 0x510-byte rows paired with funding state.
pub struct AssetGroup<'a> {
    pub group_id: u64,
    pub asset_count: u64,
    pub excluded_from_missing: &'a alloc::collections::BTreeSet<u64>,
}

pub struct FundingState<'a> {
    pub samples: &'a BTreeMap<u64, Vec<f64>>,
    pub config: Config<'a>,
}

#[derive(Debug, PartialEq)]
pub struct Collection {
    pub rates: BTreeMap<u64, f64>,
    pub missing: Vec<u64>,
}

/// Distinct exits from the caller's checked key arithmetic.
#[derive(Debug, PartialEq)]
pub enum KeyOverflow {
    Multiply,
    Add,
}

/// Collect the common prefix of the group and funding arrays. On a length
/// mismatch this models continuation after the diagnostic returns, assuming
/// unchanged inputs. Overflow reports the exit without exposing partial state.
pub fn collect_rates(
    groups: &[AssetGroup<'_>],
    states: &[FundingState<'_>],
) -> Result<Collection, KeyOverflow> {
    let mut rates = BTreeMap::new();
    let mut missing = Vec::new();
    for (group, state) in groups.iter().zip(states) {
        for index in 0..group.asset_count {
            let key = group
                .group_id
                .checked_mul(10_000)
                .ok_or(KeyOverflow::Multiply)?
                .checked_add(index)
                .ok_or(KeyOverflow::Add)?;
            let value = rate(key, state.samples, &state.config).unwrap_or_else(|| {
                if key < 10_000 && !group.excluded_from_missing.contains(&key) {
                    missing.push(key);
                }
                0.0
            });
            rates.insert(key, value);
        }
    }
    Ok(Collection { rates, missing })
}
