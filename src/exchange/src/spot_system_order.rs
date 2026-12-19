//! Spot orders of the system address `0xee..ee` on node #115: 0x54c9200,
//! with the same body at 0x54c8bf0 and 0x2bedf20 (other books offset and
//! insert/settle/flush callees). begin_block 0x54a9c70 calls it for the dust
//! conversion (RE-008-node115-begin-block-spot-dust-place).
//!
//! The order is an immediate-or-cancel ask by [`SYSTEM_USER_EE`]. The
//! caller's word goes to the descriptor's order-kind field (+0x48), which
//! 0x4497070 names through the table at 0x7cf5b0; begin_block passes 7,
//! "Spot Dust Conversion".
use crate::{clock::ExchangeTime, spot_status::SpotOrderKind};
use node115_assets::{Px, Side, Sz};
use node115_orderbook::{tif_name_codec::Tif, InsertOrderRequest, SYSTEM_USER_EE};

/// Output tag of a placed order (`i64::MIN + 0x1b`); a rejection forwards
/// the insert's 32-byte error, whose tags are below it.
pub const PLACED_TAG: u64 = (1 << 63) + 0x1b;

/// The kind word begin_block 0x54ad795 passes for a dust group.
pub const DUST_CONVERSION_KIND: u64 = 7;

/// Kinds in the order of the name table at 0x7cf5b0.
const KINDS: [SpotOrderKind; 11] = [
    SpotOrderKind::Limit,
    SpotOrderKind::Market,
    SpotOrderKind::TakeProfitMarket,
    SpotOrderKind::TakeProfitLimit,
    SpotOrderKind::StopMarket,
    SpotOrderKind::StopLimit,
    SpotOrderKind::VaultClose,
    SpotOrderKind::SpotDustConversion,
    SpotOrderKind::BorrowLiquidation,
    SpotOrderKind::TwapSlice,
    SpotOrderKind::TrailingStopMarket,
];

/// The order 0x54c9200 builds before the insert. Fields it leaves as empty
/// options (+0x10, +0x20, +0x58, +0xa1, +0xb8), the empty Vec at +0x30, the
/// reduce-only byte +0xa0 and the priority argument are constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemSpotOrder {
    pub pair: u64,
    /// Limit price, +0x90.
    pub px: u64,
    /// Size, the payload of the option at +0/+8.
    pub sz: u64,
    /// The caller's word, +0x48.
    pub kind: u64,
    /// The exchange clock (+0x60/+0x64/+0x68) in Unix milliseconds, floored
    /// at zero, +0x98.
    pub timestamp: u64,
}

impl SystemSpotOrder {
    /// +0xc8.
    pub const USER: [u8; 20] = SYSTEM_USER_EE;
    /// Byte +0xb2 is 1.
    pub const SIDE: Side = Side::Ask;
    /// Byte +0xdc is 1.
    pub const TIF: Tif = Tif::Ioc;

    pub fn new(pair: u64, px: u64, sz: u64, kind: u64, now: ExchangeTime) -> Self {
        Self {
            pair,
            px,
            sz,
            kind,
            timestamp: now.unix_millis(),
        }
    }

    /// The name-table entry of the kind word, if it has one.
    pub fn kind(&self) -> Option<SpotOrderKind> {
        usize::try_from(self.kind)
            .ok()
            .and_then(|i| KINDS.get(i))
            .copied()
    }

    /// The order as the book layer's request; the ID is allocated by the
    /// insert.
    pub fn insert_request(&self, oid: u64) -> InsertOrderRequest {
        InsertOrderRequest {
            oid,
            user: Self::USER,
            side: Self::SIDE,
            limit_px: Px(self.px),
            sz: Sz(self.sz),
            tif: Self::TIF,
            reduce_only: false,
            timestamp: self.timestamp,
            cloid: None,
            builder: None,
        }
    }
}

/// Before the order: when the system address has a nonzero total of token 0
/// (its row in the spot users at exchange +0x3f0, or the lazy empty row
/// 0x64fd958), slot 0x64e78e0 (0x3bfc100) is called with the spot
/// clearinghouse, token 0 and 0.
pub fn sweeps_token0(system_token0_total: Option<u64>) -> bool {
    matches!(system_token0_total, Some(total) if total != 0)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SystemOrderResult {
    /// The insert succeeded: its word +0x38 and the saturating sum of the
    /// fills' +0x268. Every carrying addition is reported through
    /// 0x4524e40 once.
    Placed {
        word: u64,
        notional: u64,
        overflow_reports: usize,
    },
    /// The insert's error, forwarded word for word.
    Rejected([u64; 4]),
}

impl SystemOrderResult {
    /// The four output words.
    pub fn words(&self) -> [u64; 4] {
        match *self {
            Self::Placed { word, notional, .. } => [PLACED_TAG, word, notional, 0],
            Self::Rejected(error) => error,
        }
    }
}

/// The book bound: `pair` past the spot books panics with
/// `Option::unwrap` (Location 0x64b6660, l1/books.rs:19:47) before the
/// insert, after the sweep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingBook;

pub fn check_book(pair: u64, books: u64) -> Result<(), MissingBook> {
    if pair < books {
        Ok(())
    } else {
        Err(MissingBook)
    }
}

/// The result after the insert: `Ok((fill notionals, word +0x38))` or the
/// insert's error. The fills are settled (0x5b03040) before the sum, and the
/// events queued by the insert are flushed on both paths.
pub fn system_order_result(insert: Result<(&[u64], u64), [u64; 4]>) -> SystemOrderResult {
    match insert {
        Err(error) => SystemOrderResult::Rejected(error),
        Ok((notionals, word)) => {
            let mut notional = 0u64;
            let mut overflow_reports = 0;
            for &n in notionals {
                notional = notional.checked_add(n).unwrap_or_else(|| {
                    overflow_reports += 1;
                    u64::MAX
                });
            }
            SystemOrderResult::Placed {
                word,
                notional,
                overflow_reports,
            }
        }
    }
}
