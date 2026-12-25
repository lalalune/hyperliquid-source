//! Upstream crate of the row-count probe: table layout, key codecs, table kinds, startup value.
//! Independently authored from the #115 bodies listed in README.md. Names are inferred.
pub mod rocksdb;
pub mod clock;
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
    #[inline]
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

impl Part for u64 {
    #[inline]
    fn bytes(&self) -> Vec<u8> {
        self.to_be_bytes().to_vec()
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(u64::from_be_bytes)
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
    #[inline]
    pub fn row_prefix(&self, k: K) -> Vec<u8> {
        let parts: &[Vec<u8>] = &[self.prefix.clone(), k.bytes()];
        parts.concat()
    }
    pub fn table_prefix(&self) -> Vec<u8> { self.prefix.clone() }
    /// Full key of one row. Out of line in the hub build only, as in #115.
    #[inline]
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
impl Mode {
    #[inline]
    pub fn named(self) -> bool {
        use Mode::*;
        match self {
            EvmBlocks | EvmStateAccounts | EvmStateContracts | EvmStateStorage => true,
            Candle | FundingLedgerUpdates | NonFundingLedgerUpdates | BoleInterest | PortfolioSamples | UserFills
            | AssetTrades | LegacyRewardHistory | ExplorerUserTxs | FundingHistory | AssetCtxHistory | OrderHistory
            | UserTwapSliceFills | TwapHistory | UserPositionSamples | UserAggregatedFills | SpotEvents | GovProposals
            | DelegatorEvents | DelegatorRewardHistory | ValidatorBucketStats | EvmTxs | EvmBlockNumbers
            | SettledOutcomes | SettledQuestions => false,
        }
    }
    #[inline]
    pub fn encode<T: serde::Serialize>(self, v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        if self.named() { rmp_serde::to_vec_named(v) } else { rmp_serde::to_vec(v) }
    }
    /// The encoded value, or an empty one when encoding fails.
    #[cfg(not(any(neg_joined, neg_split)))]
    #[inline]
    pub fn encode_or_empty<T: serde::Serialize>(self, v: &T) -> Vec<u8> {
        match self.encode(v) {
            Ok(bytes) => bytes,
            Err(_) => Vec::new(),
        }
    }
    #[cfg(neg_joined)]
    #[inline]
    pub fn encode_or_empty<T: serde::Serialize>(self, v: &T) -> Vec<u8> {
        self.encode(v).unwrap_or_else(|_| Vec::new())
    }
    #[cfg(neg_split)]
    #[inline]
    pub fn encode_or_empty<T: serde::Serialize>(self, v: &T) -> Vec<u8> {
        if self.named() {
            rmp_serde::to_vec_named(v).unwrap_or_else(|_| Vec::new())
        } else {
            rmp_serde::to_vec(v).unwrap_or_else(|_| Vec::new())
        }
    }
}
