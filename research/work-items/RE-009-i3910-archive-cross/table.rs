//! Adapted from RE-009-i3910-table-entry-count and RE-009-i3910-storage-dec24-range-scan.
//! Independently authored from the #115 bodies listed in README.md. Names are inferred.
use std::{marker::PhantomData, sync::Arc};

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

use std::ptr::NonNull;
/// Stand-in for the store error: tags 0 and 1 own nothing, 2 is one pointer dropped through the first
/// slot of its vtable (as `anyhow::Error`), 3 and 4 own a string.
#[repr(u64)]
pub enum Error {
    BadKey,
    Missing,
    Any(Thin),
    Text(String),
    Decode(String),
}
pub struct Thin(NonNull<Head>);
#[repr(C)]
pub struct Head {
    vtable: &'static VTable,
}
pub struct VTable {
    drop: unsafe fn(NonNull<Head>),
}
impl Drop for Thin {
    fn drop(&mut self) {
        unsafe { (self.0.as_ref().vtable.drop)(self.0) }
    }
}

/// One part of a row key.
pub trait Part: Copy + Default {
    fn bytes(&self) -> Vec<u8>;
    /// The part in the bytes after the row prefix; `None` if there are no bytes.
    fn suffix(rest: &[u8]) -> Result<Option<Self>, Error>;
}
impl Part for () {
    #[inline]
    fn bytes(&self) -> Vec<u8> {
        Vec::new()
    }
    fn suffix(rest: &[u8]) -> Result<Option<Self>, Error> {
        if rest.is_empty() {
            Ok(Some(()))
        } else {
            Err(Error::BadKey)
        }
    }
}
impl Part for u64 {
    #[inline]
    fn bytes(&self) -> Vec<u8> {
        #[cfg(not(neg_key))]
        return self.to_be_bytes().to_vec();
        #[cfg(neg_key)]
        self.to_le_bytes().to_vec()
    }
    fn suffix(rest: &[u8]) -> Result<Option<Self>, Error> {
        let mut bytes = [0u8; 8];
        let count = match rest.len() {
            0 => 0usize,
            8 => {
                bytes.copy_from_slice(rest);
                1
            }
            _ => return Err(Error::BadKey),
        };
        #[cfg(not(ctl_endian))]
        let decode = u64::from_be_bytes;
        #[cfg(ctl_endian)]
        let decode = u64::from_le_bytes;
        Ok((0..count).map(|_| decode(bytes)).last())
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
    /// Only an explicitly encoded part can set the tracker limits.
    pub fn key(rest: &[u8]) -> Option<L> {
        match L::suffix(rest) {
            Ok(x) if x.is_none() => None,
            Ok(x) => x,
            Err(_) => None,
        }
    }

    /// Bytes shared by every row of `k`.
    #[inline(never)]
    pub fn row_prefix(&self, k: K) -> Vec<u8> {
        let parts: &[Vec<u8>] = &[self.prefix.clone(), k.bytes()];
        parts.concat()
    }
    /// Full key of one row. Kept out of line as observed in the archive writer.
    #[inline(never)]
    pub fn row_key(&self, k: K, l: L) -> Vec<u8> {
        let parts: &[Vec<u8>] = &[self.row_prefix(k), l.bytes()];
        parts.concat()
    }
}

#[allow(dead_code)]
mod build_mode;
pub fn startup_word() -> &'static str {
    build_mode::cached_arguments()
}

impl Part for [u8; 32] {
    fn bytes(&self) -> Vec<u8> {
        self.to_vec()
    }
    fn suffix(rest: &[u8]) -> Result<Option<Self>, Error> {
        if rest.is_empty() {
            Ok(None)
        } else {
            rest.try_into().map(Some).map_err(|_| Error::BadKey)
        }
    }
}
