//! Upstream crate of the row-count probe: table layout, key codecs, table kinds, startup value.
//! ../RE-009-i3910-table-entry-count/table.rs with the suffix reader of the block table (`Part::key`).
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
    /// The part held by the bytes after the row prefix, if they hold one.
    fn key(rest: &[u8]) -> Option<Self>;
}

impl Part for () {
    fn bytes(&self) -> Vec<u8> {
        Vec::new()
    }
    fn key(rest: &[u8]) -> Option<Self> {
        rest.is_empty().then_some(())
    }
}

/// The eight-byte suffix as a sequence of no or one big-endian value, reduced with `last()`.
/// `None` for any length other than 0 and 8.
fn read(rest: &[u8]) -> Option<u64> {
    let mut bytes = [0u8; 8];
    let count = match rest.len() {
        0 => 0usize,
        8 => {
            bytes.copy_from_slice(rest);
            1
        }
        _ => return None,
    };
    #[cfg(not(ctl_little))]
    let value = |_| u64::from_be_bytes(bytes);
    #[cfg(ctl_little)]
    let value = |_| u64::from_le_bytes(bytes);
    (0..count).map(value).last()
}

impl Part for u64 {
    fn bytes(&self) -> Vec<u8> {
        self.to_be_bytes().to_vec()
    }
    /// `read`, then a second, empty sequence. The second step never gives a value. It is a build
    /// device that leaves the two tests on the option tag seen at 0x51eb3e0 and 0x51eb3e6.
    fn key(rest: &[u8]) -> Option<Self> {
        #[cfg(ctl_direct)]
        return Some(u64::from_be_bytes(rest.try_into().ok()?));
        #[cfg(not(ctl_direct))]
        if let Some(l) = read(rest) {
            return Some(l);
        }
        #[cfg(ctl_one_step)]
        return None;
        #[cfg(not(any(ctl_one_step, ctl_direct)))]
        None::<u64>.iter().copied().last()
    }
}

macro_rules! fixed {
    ($($n:literal)*) => {$(
        impl Part for [u8; $n] {
            fn bytes(&self) -> Vec<u8> {
                self.to_vec()
            }
            fn key(rest: &[u8]) -> Option<Self> {
                rest.try_into().ok()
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
    fn key(_: &[u8]) -> Option<Self> {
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
