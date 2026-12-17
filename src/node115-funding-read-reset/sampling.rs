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
        if !self.interval.begin(owner.millis()) {
            return None;
        }
        if rows.len() != ledgers.len() {
            mismatch();
        }
        let mut auxiliary = BTreeMap::new();
        for (i, (row, ledger)) in rows.iter_mut().zip(ledgers).enumerate() {
            let (metadata, records) = collect(i, row, ledger);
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
        Some(auxiliary)
    }
}
