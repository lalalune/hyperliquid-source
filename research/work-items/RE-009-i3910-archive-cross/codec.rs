//! The branch-local error propagation of RE-009-i3910-storage-dec24-block-write.
use table::Mode;
pub trait Codec: Sized + Copy {
    fn named(self) -> bool;

    #[inline]
    fn encode<T: serde::Serialize>(self, v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        #[cfg(not(neg_result))]
        return Ok(if self.named() {
            rmp_serde::to_vec_named(v)?
        } else {
            rmp_serde::to_vec(v)?
        });
        #[cfg(neg_result)]
        if self.named() {
            rmp_serde::to_vec_named(v)
        } else {
            rmp_serde::to_vec(v)
        }
    }

    #[inline]
    fn encode_or_empty<T: serde::Serialize>(self, v: &T) -> Vec<u8> {
        self.encode(v).unwrap_or_else(|_| Vec::new())
    }
}
impl Codec for Mode {
    #[inline]
    fn named(self) -> bool {
        use Mode::*;
        match self {
            EvmBlocks | EvmStateAccounts | EvmStateContracts | EvmStateStorage => true,
            Candle
            | FundingLedgerUpdates
            | NonFundingLedgerUpdates
            | BoleInterest
            | PortfolioSamples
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
            | ValidatorBucketStats
            | EvmTxs
            | EvmBlockNumbers
            | SettledOutcomes
            | SettledQuestions => false,
        }
    }
}
