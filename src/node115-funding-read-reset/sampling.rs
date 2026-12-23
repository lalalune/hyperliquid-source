use crate::{CollectedPremium, FundingTime, Row, SampleInterval};
use std::collections::BTreeMap;

/// Owner state through the sampling loop, before the elapsed-time check.
/// A zero date marks an absent endpoint. The other words may be stale.
pub struct Sampling {
    pub interval: SampleInterval,
    pub first: FundingTime,
    pub latest: FundingTime,
}

impl Sampling {
    /// The owner clock at +0x60 gates the pass independently of the stamp
    /// copied from the caller. Each paired ledger supplies its +0x378 word
    /// and a normally returned collector list. One auxiliary map spans all
    /// pairs. None means skipped, Some(empty) clears both endpoint dates.
    pub fn sample<L>(
        &mut self,
        owner: FundingTime,
        stamp: FundingTime,
        rows: &mut [Row],
        ledgers: &[L],
        mismatch: impl FnOnce(),
        mut collect: impl FnMut(usize, &Row, &L) -> (u64, Vec<CollectedPremium>),
    ) -> Option<BTreeMap<u64, u64>> {
        self.try_sample(owner, stamp, rows, ledgers, mismatch, |i, row, ledger| {
            Ok::<_, std::convert::Infallible>(collect(i, row, ledger))
        })
        .unwrap_or_else(|never| match never {})
    }

    /// Stop at the first collector without a returned list. At the calls
    /// 0x54b76c4 and 0x2be08f4 the bucket and earlier rows are committed,
    /// but neither endpoint has been updated. Err represents that boundary,
    /// without modeling native unwind or exposing the temporary map.
    pub fn try_sample<L, E>(
        &mut self,
        owner: FundingTime,
        stamp: FundingTime,
        rows: &mut [Row],
        ledgers: &[L],
        mismatch: impl FnOnce(),
        mut collect: impl FnMut(usize, &Row, &L) -> Result<(u64, Vec<CollectedPremium>), E>,
    ) -> Result<Option<BTreeMap<u64, u64>>, E> {
        if !self.interval.begin(owner.millis()) {
            return Ok(None);
        }
        if rows.len() != ledgers.len() {
            mismatch();
        }
        let mut auxiliary = BTreeMap::new();
        for (i, (row, ledger)) in rows.iter_mut().zip(ledgers).enumerate() {
            let (metadata, records) = collect(i, row, ledger)?;
            row.apply_premiums(&records, (metadata == 1 << 63).then_some(&mut auxiliary));
        }
        if auxiliary.is_empty() {
            self.first.0[0] = 0;
            self.latest.0[0] = 0;
        } else {
            if self.first.0[0] == 0 {
                self.first = stamp;
            }
            self.latest = stamp;
        }
        Ok(Some(auxiliary))
    }
}

impl Sampling {
    /// For a nonempty pass, apply the owner's +0x4200 threshold. Supply
    /// the packed-date difference at 0x162a290 (latest minus first) as
    /// floor seconds and normalized nanos. None preserves its fault edge.
    /// A zero first date has already been replaced by sample().
    pub fn auxiliary_gate(
        &self,
        threshold: f64,
        difference: impl FnOnce(FundingTime, FundingTime) -> Option<(i64, u32)>,
    ) -> Option<(f64, bool)> {
        let (seconds, nanos) = difference(self.latest, self.first)?;
        // A negative floor second remains nonpositive even after adding
        // the fraction. Its signed remainder conversion clamps to +0.
        let elapsed = if seconds < 0 {
            0.0
        } else {
            seconds as f64 + f64::from(nanos) / 1_000_000_000.0
        };
        Some((elapsed, elapsed > threshold))
    }

    /// Visit the admitted map without deleting suppressed entries. The
    /// mode is the byte reached through the caller's stack +0x388 pointer.
    pub fn auxiliary_entries(
        auxiliary: &BTreeMap<u64, u64>,
        mode: u8,
    ) -> impl Iterator<Item = (&u64, &u64)> {
        auxiliary
            .iter()
            .filter(move |&(&key, _)| mode != 2 || !matches!(key, 125 | 135))
    }
}

/// State at the temporary set handoff, before the caller drops it.
#[derive(Debug, PartialEq, Eq)]
pub enum AuxiliarySelection<'a> {
    DifferenceFault,
    Skipped,
    Built(std::collections::BTreeSet<&'a u64>),
}

impl Sampling {
    /// Complete the auxiliary branch for the map returned by sample().
    /// An empty input bypasses time arithmetic. A nonempty input can
    /// pass the threshold and still produce an empty set in mode two.
    pub fn select_auxiliary<'a>(
        &self,
        auxiliary: &'a BTreeMap<u64, u64>,
        mode: u8,
        threshold: f64,
        difference: impl FnOnce(FundingTime, FundingTime) -> Option<(i64, u32)>,
    ) -> AuxiliarySelection<'a> {
        if auxiliary.is_empty() {
            return AuxiliarySelection::Skipped;
        }
        match self.auxiliary_gate(threshold, difference) {
            None => AuxiliarySelection::DifferenceFault,
            Some((_, false)) => AuxiliarySelection::Skipped,
            Some((_, true)) => AuxiliarySelection::Built(
                Self::auxiliary_entries(auxiliary, mode)
                    .map(|(key, _)| key)
                    .collect(),
            ),
        }
    }
}
