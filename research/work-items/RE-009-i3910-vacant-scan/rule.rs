// Ordinals copied from src/node115-db/src/db_hub.rs.
#![allow(dead_code)]
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Mode {
    Candle,
    FundingLedgerUpdates,
    NonFundingLedgerUpdates,
    BoleInterest,
    PortfolioSamples,
    UserFills,
    AssetTrades,
    LegacyRewardHistory,
    ExplorerUserTxs,
    FundingHistory,
    AssetCtxHistory,
    OrderHistory,
    UserTwapSliceFills,
    TwapHistory,
    UserPositionSamples,
    UserAggregatedFills,
    SpotEvents,
    GovProposals,
    DelegatorEvents,
    DelegatorRewardHistory,
    ValidatorBucketStats,
    EvmTxs,
    EvmBlockNumbers,
    EvmBlocks,
    SettledOutcomes,
    SettledQuestions,
    EvmStateAccounts,
    EvmStateContracts,
    EvmStateStorage,
}
use Mode::*;
#[repr(u64)]
#[derive(Debug, PartialEq)]
pub enum Progress {
    Empty,
    Fixed(u64),
    Counting(u64),
}

pub struct Scan {
    mode: Mode,
    found: bool,
    exact: bool,
    n: u64,
}
impl Scan {
    #[inline(always)]
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            found: false,
            exact: false,
            n: 0,
        }
    }
    #[inline(always)]
    pub fn observe(&mut self, rest: &[u8]) -> Option<Progress> {
        if rest.is_empty() {
            self.exact = true;
            if !self.found {
                match self.mode {
                    Candle
                    | NonFundingLedgerUpdates
                    | UserFills
                    | AssetTrades
                    | LegacyRewardHistory
                    | ExplorerUserTxs
                    | FundingHistory
                    | AssetCtxHistory
                    | OrderHistory
                    | UserTwapSliceFills
                    | TwapHistory
                    | UserPositionSamples
                    | UserAggregatedFills
                    | SpotEvents
                    | GovProposals
                    | DelegatorEvents
                    | DelegatorRewardHistory
                    | ValidatorBucketStats => self.found = true,
                    EvmTxs | EvmBlockNumbers | EvmBlocks | SettledOutcomes | SettledQuestions
                    | EvmStateAccounts | EvmStateContracts | EvmStateStorage => self.found = true,
                    _ => return Some(Progress::Fixed(self.n)),
                }
            }
        }
        self.n = self.n.saturating_add(1);
        None
    }
    #[inline(always)]
    pub fn slow_sample(&self) -> bool {
        self.n > 5000
    }
    #[inline(always)]
    pub fn finish(self) -> Progress {
        if !self.found || !self.exact {
            return Progress::Empty;
        }
        match self.mode {
            Candle
            | NonFundingLedgerUpdates
            | UserFills
            | AssetTrades
            | LegacyRewardHistory
            | ExplorerUserTxs
            | FundingHistory
            | AssetCtxHistory
            | OrderHistory
            | UserTwapSliceFills
            | TwapHistory
            | UserPositionSamples
            | UserAggregatedFills
            | SpotEvents
            | GovProposals
            | DelegatorEvents
            | DelegatorRewardHistory
            | ValidatorBucketStats => Progress::Counting(self.n),
            EvmTxs | EvmBlockNumbers | EvmBlocks | SettledOutcomes | SettledQuestions
            | EvmStateAccounts | EvmStateContracts | EvmStateStorage => Progress::Empty,
            _ => Progress::Fixed(self.n),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mode_matrix() {
        // Compare with the three native bit tests, including the earlier return.
        for mode in [
            Candle,
            FundingLedgerUpdates,
            NonFundingLedgerUpdates,
            BoleInterest,
            PortfolioSamples,
            UserFills,
            AssetTrades,
            LegacyRewardHistory,
            ExplorerUserTxs,
            FundingHistory,
            AssetCtxHistory,
            OrderHistory,
            UserTwapSliceFills,
            TwapHistory,
            UserPositionSamples,
            UserAggregatedFills,
            SpotEvents,
            GovProposals,
            DelegatorEvents,
            DelegatorRewardHistory,
            ValidatorBucketStats,
            EvmTxs,
            EvmBlockNumbers,
            EvmBlocks,
            SettledOutcomes,
            SettledQuestions,
            EvmStateAccounts,
            EvmStateContracts,
            EvmStateStorage,
        ] {
            let m = mode as u32;
            let mut scan = Scan::new(mode);
            assert_eq!(scan.observe(b"x"), None);
            assert_eq!(scan.finish(), Progress::Empty);
            let mut scan = Scan::new(mode);
            let early = m.wrapping_sub(5) >= 24 && (5 >> m) & 1 == 0;
            if early {
                assert_eq!(scan.observe(b""), Some(Progress::Fixed(0)));
                assert_eq!(scan.n, 0);
            } else {
                assert_eq!(scan.observe(b""), None);
                assert_eq!(scan.observe(b"x"), None);
                let expected = if (0x1fffe5 >> m) & 1 == 1 {
                    Progress::Counting(2)
                } else if (0x1fe00000 >> m) & 1 == 1 {
                    Progress::Empty
                } else {
                    Progress::Fixed(2)
                };
                assert_eq!(scan.finish(), expected);
            }
        }
    }
    #[test]
    fn threshold_and_saturation() {
        let mut s = Scan::new(Candle);
        assert_eq!(s.observe(b""), None);
        for _ in 1..5000 {
            assert_eq!(s.observe(&[1]), None);
        }
        assert!(!s.slow_sample());
        assert_eq!(s.observe(&[2]), None);
        assert!(s.slow_sample());
        s.n = u64::MAX;
        assert_eq!(s.observe(&[3]), None);
        assert_eq!(s.finish(), Progress::Counting(u64::MAX));
    }
}
