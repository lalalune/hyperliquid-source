//! Selected funding read-then-reset handoff from node #115.
//! Rows are a logical projection; native allocation/tree shapes are premises.
mod distribution;
pub use distribution::{Distribution, FundingTime};
mod sampling;
pub use sampling::{AuxiliarySelection, Sampling};
mod producer;
pub use producer::{CollectedPremium, FoldError, SampleInterval};

use node115_funding_rate::{Config, rate};
use std::collections::{BTreeMap, BTreeSet};

pub struct Row {
    pub group_word: u64,
    pub item_count: u64,
    pub samples: BTreeMap<u64, Vec<f64>>,
}
#[derive(Debug, PartialEq)]
pub struct RateRead {
    pub row: usize,
    pub key: u64,
    pub value: Option<f64>,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    KeyOverflow,
}

#[derive(Default)]
pub struct FundingBatch {
    pub rates: BTreeMap<u64, f64>,
    pub missing_keys: Vec<u64>,
}

/// The two checked arithmetic exits before the rate call.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyFault {
    Multiply { row: usize },
    Add { row: usize, index: u64 },
}

impl FundingBatch {
    /// Fold in caller order. On failure the batch describes the temporary
    /// map and missing list at the fault, before any settlement or unwind.
    pub fn read_into(
        &mut self,
        rows: &[Row],
        configs: &[Config<'_>],
        exclusions: &[BTreeSet<u64>],
    ) -> Result<(), KeyFault> {
        assert_eq!(rows.len(), exclusions.len());
        visit_rates(rows, configs, |read| {
            self.collect_reads(std::slice::from_ref(&read), exclusions)
        })
    }

    /// Apply direct helper results in traversal order before settlement.
    pub fn collect_reads(&mut self, reads: &[RateRead], exclusions: &[BTreeSet<u64>]) {
        for read in reads {
            let value = read.value.unwrap_or_else(|| {
                if read.key < 10_000 && !exclusions[read.row].contains(&read.key) {
                    self.missing_keys.push(read.key);
                }
                0.0
            });
            self.rates.insert(read.key, value);
        }
    }
}

/// Snapshot direct rate-helper results in outer-row then inner-index order.
/// Pass successful reads to FundingBatch::collect_reads for the caller fallback.
pub fn read_rates(rows: &[Row], configs: &[Config<'_>]) -> Result<Vec<RateRead>, Stop> {
    let mut results = Vec::new();
    visit_rates(rows, configs, |read| results.push(read)).map_err(|_| Stop::KeyOverflow)?;
    Ok(results)
}

fn visit_rates(
    rows: &[Row],
    configs: &[Config<'_>],
    mut visit: impl FnMut(RateRead),
) -> Result<(), KeyFault> {
    assert_eq!(rows.len(), configs.len(), "paired row premise");
    for (row_index, (row, config)) in rows.iter().zip(configs).enumerate() {
        for index in 0..row.item_count {
            let key = row
                .group_word
                .checked_mul(10_000)
                .ok_or(KeyFault::Multiply { row: row_index })?
                .checked_add(index)
                .ok_or(KeyFault::Add {
                    row: row_index,
                    index,
                })?;
            visit(RateRead {
                row: row_index,
                key,
                value: rate(key, &row.samples, config),
            });
        }
    }
    Ok(())
}

/// A stop preserves completed rows. The failing settlement can already
/// have changed external balances, but its samples have not been cleared.
#[derive(Debug, PartialEq, Eq)]
pub enum DistributionStop<E> {
    Read(KeyFault),
    Settlement { row: usize, error: E },
}

/// Enter after the distribution gate. All paired rows contribute to one
/// map before settlement begins. The callback includes result cleanup.
pub fn distribute<E>(
    rows: &mut [Row],
    configs: &[Config<'_>],
    exclusions: &[BTreeSet<u64>],
    mut settle: impl FnMut(usize, &BTreeMap<u64, f64>) -> Result<(), E>,
) -> Result<(), DistributionStop<E>> {
    assert_eq!(rows.len(), configs.len());
    assert_eq!(rows.len(), exclusions.len());
    let mut ledgers = vec![(); rows.len()];
    distribute_to(
        rows,
        configs,
        exclusions,
        &mut ledgers,
        |_| unreachable!(),
        |i, _, rates| settle(i, rates),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairMismatch {
    BeforeRead,
    BeforeSettlement,
}

/// The sample and clearinghouse slices can differ in length. Metadata
/// (group, count, config and exclusions) is required only for paired rows.
/// Both diagnostics are assumed to return without changing either length.
/// A read fault precedes the second diagnostic and any ledger writes.
pub fn distribute_to<L, E>(
    rows: &mut [Row],
    configs: &[Config<'_>],
    exclusions: &[BTreeSet<u64>],
    ledgers: &mut [L],
    mut mismatch: impl FnMut(PairMismatch),
    mut settle: impl FnMut(usize, &mut L, &BTreeMap<u64, f64>) -> Result<(), E>,
) -> Result<(), DistributionStop<E>> {
    let unequal = rows.len() != ledgers.len();
    if unequal {
        mismatch(PairMismatch::BeforeRead);
    }
    let n = rows.len().min(ledgers.len());
    let mut batch = FundingBatch::default();
    batch
        .read_into(&rows[..n], &configs[..n], &exclusions[..n])
        .map_err(DistributionStop::Read)?;
    drop(batch.missing_keys);
    if unequal {
        mismatch(PairMismatch::BeforeSettlement);
    }
    for (index, (row, ledger)) in rows.iter_mut().zip(ledgers).enumerate() {
        settle(index, ledger, &batch.rates)
            .map_err(|error| DistributionStop::Settlement { row: index, error })?;
        reset_after_normal_helper(row);
    }
    Ok(())
}

/// Resume at the native selected reset after the intervening per-row helper
/// and its result cleanup have returned normally. All existing map entries are
/// retained; only each vector's logical length changes to zero.
pub fn reset_after_normal_helper(row: &mut Row) {
    for samples in row.samples.values_mut() {
        samples.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config<'a>(m: &'a BTreeMap<u64, f64>) -> Config<'a> {
        Config {
            baselines: m,
            correction_bounds: m,
            default_correction_bound: 0.0,
            multipliers: m,
        }
    }
    #[test]
    fn read_then_clear_preserves_entries_and_allocation() {
        let empty = BTreeMap::new();
        let mut values = Vec::with_capacity(8);
        values.extend([0.01, 0.03]);
        let mut rows = [Row {
            group_word: 1,
            item_count: 2,
            samples: BTreeMap::from([(10_000, values), (99, vec![9.0]), (10_001, Vec::new())]),
        }];
        let ptr = rows[0].samples[&10_000].as_ptr();
        let cap = rows[0].samples[&10_000].capacity();
        let result = read_rates(&rows, &[config(&empty)]).unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].key, 10_000);
        assert_eq!(result[0].value, Some(0.0025));
        assert_eq!(result[1].value, None);
        reset_after_normal_helper(&mut rows[0]);
        assert_eq!(rows[0].samples.len(), 3);
        assert!(rows[0].samples.values().all(Vec::is_empty));
        assert_eq!(rows[0].samples[&10_000].as_ptr(), ptr);
        assert_eq!(rows[0].samples[&10_000].capacity(), cap);
        assert!(
            read_rates(&rows, &[config(&empty)])
                .unwrap()
                .iter()
                .all(|x| x.value.is_none())
        );
        rows[0].samples.get_mut(&10_000).unwrap().push(0.04);
        assert_eq!(
            read_rates(&rows, &[config(&empty)]).unwrap()[0].value,
            Some(0.005)
        );
        reset_after_normal_helper(&mut rows[0]);
        assert_eq!(rows[0].samples[&10_000].capacity(), cap);
    }
    #[test]
    fn two_rows_empty_and_checked_keys() {
        let empty = BTreeMap::new();
        let rows = [
            Row {
                group_word: 2,
                item_count: 2,
                samples: BTreeMap::new(),
            },
            Row {
                group_word: 4,
                item_count: 1,
                samples: BTreeMap::new(),
            },
        ];
        let result = read_rates(&rows, &[config(&empty), config(&empty)]).unwrap();
        assert_eq!(
            result.iter().map(|r| (r.row, r.key)).collect::<Vec<_>>(),
            vec![(0, 20_000), (0, 20_001), (1, 40_000)]
        );
        assert!(read_rates(&[], &[]).unwrap().is_empty());
        let overflow = [Row {
            group_word: u64::MAX,
            item_count: 1,
            samples: BTreeMap::new(),
        }];
        assert_eq!(
            read_rates(&overflow, &[config(&empty)]),
            Err(Stop::KeyOverflow)
        );
    }
}

#[cfg(test)]
mod settlement_tests {
    use super::*;

    #[test]
    fn excluded_and_large_keys_still_enter_rates() {
        let mut batch = FundingBatch::default();
        let value = f64::from_bits(0x7ff8_0000_0000_00ab);
        let reads = [
            (0, 9999, None),
            (1, 9999, None),
            (0, 10000, None),
            (0, 1, Some(-0.0)),
            (1, 2, None),
            (1, 2, Some(value)),
            (0, 9999, None),
        ]
        .map(|(row, key, value)| RateRead { row, key, value });
        batch.collect_reads(&reads, &[BTreeSet::new(), BTreeSet::from([9999])]);
        assert_eq!(batch.missing_keys, [9999, 2, 9999]);
        assert_eq!(batch.rates.len(), 4);
        assert_eq!(batch.rates[&9999].to_bits(), 0);
        assert_eq!(batch.rates[&10000].to_bits(), 0);
        assert_eq!(batch.rates[&1].to_bits(), (-0.0_f64).to_bits());
        assert_eq!(batch.rates[&2].to_bits(), value.to_bits());
    }
}
