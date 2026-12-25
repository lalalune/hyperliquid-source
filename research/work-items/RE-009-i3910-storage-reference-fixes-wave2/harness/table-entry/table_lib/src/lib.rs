#![forbid(unsafe_code)]
//! Upstream crate of the row-count probe: table layout, key codecs, table kinds, startup value.
//! Independently authored from the #115 bodies listed in README.md. Names are inferred.
use std::{marker::PhantomData, sync::Arc, sync::LazyLock};

/// Table kinds, ordinals as in src/node115-db/src/db_hub.rs (DbKind).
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

/// What the row tracker keeps for one table key.
#[derive(Clone, Copy, PartialEq)]
pub enum Tracking {
    /// Only the first suffix is kept, so the scan stops there.
    First,
    /// First suffix, last suffix and number of rows.
    Rows,
    /// Nothing is kept.
    Nothing,
}

impl Mode {
    #[inline]
    pub fn tracking(self) -> Tracking {
        use Mode::*;
        match self {
            FundingLedgerUpdates | BoleInterest | PortfolioSamples => Tracking::First,
            EvmTxs | EvmBlockNumbers | EvmBlocks | SettledOutcomes | SettledQuestions
            | EvmStateAccounts | EvmStateContracts | EvmStateStorage => Tracking::Nothing,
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
            | ValidatorBucketStats => Tracking::Rows,
        }
    }
}

/// One part of a table key.
pub trait Part: Copy {
    fn bytes(&self) -> Vec<u8>;
    fn parse(bytes: &[u8]) -> Option<Self>;
    /// The value an empty suffix stands for.
    fn empty() -> Option<Self> {
        None
    }
    fn suffix(rest: &[u8]) -> Result<Option<Self>, ()> {
        if rest.is_empty() {
            Ok(Self::empty())
        } else {
            Self::parse(rest).ok_or(()).map(Some)
        }
    }
}

impl Part for () {
    fn bytes(&self) -> Vec<u8> {
        Vec::new()
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        bytes.is_empty().then_some(())
    }
    fn empty() -> Option<Self> {
        Some(())
    }
}

macro_rules! fixed {
    ($($n:literal)*) => {$(
        impl Part for [u8; $n] {
            fn bytes(&self) -> Vec<u8> {
                self.to_vec()
            }
            fn parse(bytes: &[u8]) -> Option<Self> {
                bytes.try_into().ok()
            }
        }
    )*};
}
fixed!(20 32);

/// EVM storage key: account and slot (limbs, least significant first).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Slot {
    pub address: [u8; 20],
    pub slot: [u64; 4],
}

impl Part for Slot {
    fn bytes(&self) -> Vec<u8> {
        let mut out = [0u8; 52];
        out[..20].copy_from_slice(&self.address);
        for (chunk, limb) in out[20..].chunks_exact_mut(8).zip(self.slot.iter().rev()) {
            chunk.copy_from_slice(&limb.to_be_bytes());
        }
        out.to_vec()
    }
    fn parse(_: &[u8]) -> Option<Self> {
        None
    }
}

#[repr(C)]
pub struct Table<K, L> {
    pub prefix: Vec<u8>,
    pub db: Arc<rocksdb::DB>,
    pub mode: Mode,
    pub _keys: PhantomData<(K, L)>,
}

impl<K: Part, L: Part> Table<K, L> {
    /// Bytes shared by every row of `k`.
    #[inline(never)]
    pub fn row_prefix(&self, k: K) -> Vec<u8> {
        let parts: &[Vec<u8>] = &[self.prefix.clone(), k.bytes()];
        parts.concat()
    }
    /// Full key of one row. Out of line in the hub build only, as in #115.
    #[cfg_attr(hub, inline(never))]
    pub fn row_key(&self, k: K, l: L) -> Vec<u8> {
        let parts: &[Vec<u8>] = &[self.row_prefix(k), l.bytes()];
        parts.concat()
    }
}

/// Stand-in for the 24-byte startup cell at 0x64f01c0 (see RE-001-node115-foundation-build-mode).
/// Only its size and forced read are used here.
static STARTUP: LazyLock<[u64; 3]> = LazyLock::new(|| [std::process::id() as u64; 3]);
pub fn startup_word() -> u64 {
    STARTUP[0]
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_tracking_matches_node115_table_partition() {
        assert!(Mode::FundingLedgerUpdates.tracking() == Tracking::First);
        assert!(Mode::BoleInterest.tracking() == Tracking::First);
        assert!(Mode::PortfolioSamples.tracking() == Tracking::First);
        assert!(Mode::EvmStateAccounts.tracking() == Tracking::Nothing);
        assert!(Mode::EvmStateContracts.tracking() == Tracking::Nothing);
        assert!(Mode::EvmStateStorage.tracking() == Tracking::Nothing);
        assert!(Mode::Candle.tracking() == Tracking::Rows);
        assert!(Mode::UserFills.tracking() == Tracking::Rows);
    }

    #[test]
    fn slot_bytes_encodes_address_then_big_endian_u256_limbs() {
        let s = Slot {
            address: [0x11; 20],
            slot: [
                0x0102_0304_0506_0708,
                0x1112_1314_1516_1718,
                0x2122_2324_2526_2728,
                0x3132_3334_3536_3738,
            ],
        };
        let encoded = s.bytes();
        assert_eq!(encoded.len(), 52);
        assert_eq!(&encoded[..20], &[0x11; 20]);
        assert_eq!(&encoded[20..28], &0x3132_3334_3536_3738u64.to_be_bytes());
        assert_eq!(&encoded[44..52], &0x0102_0304_0506_0708u64.to_be_bytes());
    }

    #[test]
    fn part_suffix_handles_empty_valid_and_malformed_slices() {
        assert_eq!(<() as Part>::suffix(&[]), Ok(Some(())));
        assert_eq!(<() as Part>::suffix(&[1]), Err(()));
        assert_eq!(<[u8; 20] as Part>::suffix(&[]), Ok(None));
        assert_eq!(<[u8; 20] as Part>::suffix(&[0xaa; 20]), Ok(Some([0xaa; 20])));
        assert_eq!(<[u8; 20] as Part>::suffix(&[0xaa; 19]), Err(()));
        assert_eq!(<[u8; 32] as Part>::suffix(&[0xbb; 32]), Ok(Some([0xbb; 32])));
        assert_eq!(<[u8; 32] as Part>::suffix(&[0xbb; 33]), Err(()));
    }
}
