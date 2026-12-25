//! Table layout, key parts, table kinds and startup value used by the row tracker probe of #115.
//! Independently authored from the bodies listed in README.md. All names are inferred.
#[cfg(not(real_rocksdb))]
pub mod rocksdb;
#[cfg(real_rocksdb)]
pub use ::rocksdb;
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

/// One part of a row key: the key prefix part or the suffix part.
pub trait Part: Copy + Default {
    fn bytes(&self) -> Vec<u8>;
    /// How many values `rest` holds; `None` when its length fits no layout.
    fn count(rest: &[u8]) -> Option<usize>;
    fn read(rest: &[u8]) -> Option<Self>;
    /// Second decoder, tried when `read` finds nothing. Inferred: see README.md.
    fn other(rest: &[u8]) -> Option<Self>;
}
impl Part for () {
    #[inline]
    fn bytes(&self) -> Vec<u8> { Vec::new() }
    fn count(r: &[u8]) -> Option<usize> { r.is_empty().then_some(1) }
    fn read(r: &[u8]) -> Option<Self> { Some(()) }
    fn other(_: &[u8]) -> Option<Self> { Vec::new().pop() }
}
impl Part for [u8; 32] {
    fn bytes(&self) -> Vec<u8> { self.to_vec() }
    fn count(r: &[u8]) -> Option<usize> { (r.len() == 32).then_some(1) }
    fn read(r: &[u8]) -> Option<Self> { r.try_into().ok() }
    fn other(_: &[u8]) -> Option<Self> { Vec::new().pop() }
}
impl Part for u64 {
    #[inline]
    fn bytes(&self) -> Vec<u8> { self.to_be_bytes().to_vec() }
    fn count(r: &[u8]) -> Option<usize> { match r.len() { 0 => Some(0), 8 => Some(1), _ => None } }
    fn read(rest: &[u8]) -> Option<Self> {
        let n = Self::count(rest)?;
        let mut b = [0u8; 8];
        if n == 1 { b.copy_from_slice(rest); }
        #[cfg(not(neg_direct_key))]
        return (0..n).map(|_| u64::from_be_bytes(b)).last();
        #[cfg(neg_direct_key)]
        return (n == 1).then(|| u64::from_be_bytes(b));
    }
    #[cfg(not(neg_other_none))]
    fn other(_: &[u8]) -> Option<Self> { Vec::new().pop() }
    #[cfg(neg_other_none)]
    fn other(_: &[u8]) -> Option<Self> { None }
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
    /// Suffix of a row key: the stored layout first, then the other one.
    pub fn key(rest: &[u8]) -> Option<L> {
        if L::count(rest).is_some() {
            if let k @ Some(_) = L::read(rest) { return k; }
            #[cfg(not(neg_one_decoder))]
            if let k @ Some(_) = L::other(rest) { return k; }
        }
        None
    }
    pub fn table_prefix(&self) -> Vec<u8> { self.prefix.clone() }
    /// Full key of one row, 0x57c48f0. Out of line here, as in #115.
    #[inline(never)]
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
