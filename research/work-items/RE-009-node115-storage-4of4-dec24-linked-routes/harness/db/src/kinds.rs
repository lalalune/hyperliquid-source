//! What the router asks of a kind and of the configuration. Accessors that stay calls until ThinLTO, as in RE-009-node115-storage-shard-router-byte-matches.
use global_constants::{AwsName::*, STATIC_CONFIG};
use db::rocks_db::RocksDbShard;
use node115_db::db_hub::DbKind;

pub fn force_build_mode() {
    let _ = base::build_mode::arguments();
}

pub fn writers_disabled() -> bool {
    matches!(
        STATIC_CONFIG.aws_name,
        Ea2 | SoloTestnet
            | SoloMainnet
            | LockerTestnet
            | LockerMainnet
            | RpcTestnet
            | RpcSandbox
            | RpcMainnet
            | RpcMainnet2
            | SoloSandbox
    )
}

pub fn prefix(kind: DbKind) -> Vec<u8> {
    kind.prefix_bytes().to_vec()
}

pub fn shard(kind: DbKind) -> RocksDbShard {
    match kind {
        DbKind::Candle
        | DbKind::FundingLedgerUpdates
        | DbKind::NonFundingLedgerUpdates
        | DbKind::BoleInterest
        | DbKind::PortfolioSamples
        | DbKind::UserFills
        | DbKind::AssetTrades
        | DbKind::LegacyRewardHistory
        | DbKind::FundingHistory
        | DbKind::AssetCtxHistory
        | DbKind::OrderHistory
        | DbKind::UserTwapSliceFills
        | DbKind::TwapHistory
        | DbKind::UserPositionSamples
        | DbKind::UserAggregatedFills
        | DbKind::SpotEvents
        | DbKind::GovProposals
        | DbKind::DelegatorEvents
        | DbKind::DelegatorRewardHistory
        | DbKind::ValidatorBucketStats
        | DbKind::SettledOutcomes
        | DbKind::SettledQuestions => RocksDbShard::Exchange,
        DbKind::ExplorerUserTxs | DbKind::EvmTxs | DbKind::EvmBlockNumbers | DbKind::EvmBlocks => {
            RocksDbShard::Rpc
        }
        DbKind::EvmStateAccounts | DbKind::EvmStateContracts | DbKind::EvmStateStorage => {
            RocksDbShard::EvmState
        }
    }
}
