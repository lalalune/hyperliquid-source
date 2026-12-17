
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DbKind {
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

impl DbKind {
    pub fn prefix(self) -> &'static [u8; 2] {
        match self {
            Self::Candle => b"cA",
            Self::FundingLedgerUpdates => b"lu",
            Self::NonFundingLedgerUpdates => b"nf",
            Self::BoleInterest => b"bi",
            Self::PortfolioSamples => b"Ps",
            Self::UserFills => b"uf",
            Self::AssetTrades => b"aT",
            Self::LegacyRewardHistory => b"rh",
            Self::ExplorerUserTxs => b"et",
            Self::FundingHistory => b"fH",
            Self::AssetCtxHistory => b"aH",
            Self::OrderHistory => b"oh",
            Self::UserTwapSliceFills => b"ts",
            Self::TwapHistory => b"th",
            Self::UserPositionSamples => b"up",
            Self::UserAggregatedFills => b"ua",
            Self::SpotEvents => b"se",
            Self::GovProposals => b"gP",
            Self::DelegatorEvents => b"de",
            Self::DelegatorRewardHistory => b"dr",
            Self::ValidatorBucketStats => b"vb",
            Self::EvmTxs => b"Et",
            Self::EvmBlockNumbers => b"En",
            Self::EvmBlocks => b"Eb",
            Self::SettledOutcomes => b"so",
            Self::SettledQuestions => b"sq",
            Self::EvmStateAccounts => b"Ea",
            Self::EvmStateContracts => b"Ec",
            Self::EvmStateStorage => b"Es",
        }
    }
    pub fn shard(self) -> RocksDbShard {
        match self {
            Self::Candle | Self::FundingLedgerUpdates | Self::NonFundingLedgerUpdates | Self::BoleInterest | Self::PortfolioSamples | Self::UserFills | Self::AssetTrades | Self::LegacyRewardHistory | Self::FundingHistory | Self::AssetCtxHistory | Self::OrderHistory | Self::UserTwapSliceFills | Self::TwapHistory | Self::UserPositionSamples | Self::UserAggregatedFills | Self::SpotEvents | Self::GovProposals | Self::DelegatorEvents | Self::DelegatorRewardHistory | Self::ValidatorBucketStats | Self::SettledOutcomes | Self::SettledQuestions => RocksDbShard::Exchange,
            Self::ExplorerUserTxs | Self::EvmTxs | Self::EvmBlockNumbers | Self::EvmBlocks => RocksDbShard::Rpc,
            _ => RocksDbShard::EvmState,
        }
    }
}
