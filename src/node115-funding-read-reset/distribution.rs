use crate::SampleInterval;

/// Original owner words at +0x60. Preserve flags and submillisecond
/// precision even when two timestamps select the same funding bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundingTime(pub [u32; 3]);

impl FundingTime {
    /// Arithmetic projection only. Calendar validity belongs to the caller.
    pub fn millis(self) -> i64 {
        let [date, seconds, nanos] = self.0;
        let prior = i64::from((date as i32) >> 13) - 1;
        let ordinal = i64::from((date >> 4) & 511);
        let days = 365 * prior + prior.div_euclid(4) - prior.div_euclid(100)
            + prior.div_euclid(400)
            + ordinal
            - 719_163;
        let seconds = days * 86_400 + i64::from(seconds);
        (seconds * 1000 + i64::from(nanos / 1_000_000)).max(0)
    }

    /// Supply the distribution interval at +0x4158, independent of sampling.
    /// Commit the bucket before any rate reads, even if settlement later stops.
    pub fn begin_distribution(self, interval: &mut SampleInterval) -> bool {
        interval.begin(self.millis())
    }
}

use crate::{DistributionStop, PairMismatch, Row, distribute_to};
use node115_funding_rate::Config;
use std::collections::{BTreeMap, BTreeSet};

/// Inputs for one visit to the owner distribution gate. Only an
/// advancing bucket requires metadata for the paired prefix.
pub struct Distribution<'a> {
    pub interval: &'a mut SampleInterval,
    pub rows: &'a mut [Row],
    pub configs: &'a [Config<'a>],
    pub exclusions: &'a [BTreeSet<u64>],
}

impl Distribution<'_> {
    /// Return false on the skip edge. On a stop, retain the advanced
    /// bucket and all completed resets. The ledger receives the original
    /// time words, including low date flags and fractional nanoseconds.
    pub fn run<L, E>(
        &mut self,
        time: FundingTime,
        ledgers: &mut [L],
        mismatch: impl FnMut(PairMismatch),
        mut settle: impl FnMut(usize, &mut L, FundingTime, &BTreeMap<u64, f64>) -> Result<(), E>,
    ) -> Result<bool, DistributionStop<E>> {
        if !time.begin_distribution(self.interval) {
            return Ok(false);
        }
        distribute_to(
            self.rows,
            self.configs,
            self.exclusions,
            ledgers,
            mismatch,
            |index, ledger, rates| settle(index, ledger, time, rates),
        )?;
        Ok(true)
    }
}
