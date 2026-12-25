//! Funding payment rows for the event sink, node #115 0x51fc8f0 and its
//! conversion 0x5960e20 (`l1/src/perp_meta.rs:163`). begin_block 0x54a9c70
//! calls 0x51fc8f0 at 0x54aa26d after each dex's settlement 0x44770f0 with
//! the settlement's 72-byte payment records. Evidence:
//! research/work-items/RE-008-node115-begin-block-funding-events.

use node115_assets::meta::PerpMeta;
use node115_assets::pdi::PDI_STRIDE;
use node115_funding_settlement_user::Record;

/// One converted 72-byte row (name string, three doubles, 20-byte user).
#[derive(Clone, Debug, PartialEq)]
pub struct FundingEventRow {
    /// Universe name of the record's asset; empty when the asset is not in
    /// this dex's universe (0x5960f65/0x5960f86) or the name is empty.
    pub coin: String,
    /// Payment divided by 1e6 (0x4599a0).
    pub usdc: f64,
    /// Signed size divided by 10^sz_decimals; 0.0 for size 0 without a lookup.
    pub szi: f64,
    /// The record's rate, unchanged.
    pub funding_rate: f64,
    pub user: crate::Address,
}

/// Variant word of the event, 1<<63 plus this value (0x51fca24).
pub const FUNDING_EVENT_VARIANT: u64 = 5;

/// A nonzero size whose asset is outside the universe reaches the bounds
/// panic at 0x59610b1 (`perp_meta.rs:163`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetaIndexPanic {
    pub asset: u64,
}

const fn divisors() -> [f64; 256] {
    // The target table at 0x91ea50, built by repeated multiplication.
    let mut t = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        t[i] = t[i - 1] * 10.0;
        i += 1;
    }
    t
}
const DIVISORS: [f64; 256] = divisors();

/// The universe row of `asset` when its dex is this meta's and its index
/// is in range (unsigned division by 10000, then `index < len`).
fn row(meta: &PerpMeta, asset: u64) -> Option<&node115_assets::meta::PerpAssetMeta> {
    if asset / PDI_STRIDE != meta.pdi.0 {
        return None;
    }
    meta.universe.get(usize::try_from(asset % PDI_STRIDE).ok()?)
}

/// Convert the records in order, as 0x5960e20 does in place.
pub fn funding_event_rows(
    meta: &PerpMeta,
    records: &[Record],
) -> Result<Vec<FundingEventRow>, MetaIndexPanic> {
    records
        .iter()
        .map(|r| {
            let found = row(meta, r.asset);
            let coin = found.map(|m| m.name.clone()).unwrap_or_default();
            let szi = if r.size == 0 {
                0.0
            } else {
                let m = found.ok_or(MetaIndexPanic { asset: r.asset })?;
                r.size as f64 / DIVISORS[usize::from(m.sz_decimals)]
            };
            Ok(FundingEventRow {
                coin,
                usdc: r.payment as f64 / 1e6,
                szi,
                funding_rate: r.rate,
                user: r.user,
            })
        })
        .collect()
}

/// 0x51fc8f0 with the optional consumer at exchange +0x11b0 absent: no
/// event without a sink (+0xf58 equal to 1<<63), otherwise one event.
pub fn funding_event(
    sink: bool,
    meta: &PerpMeta,
    records: &[Record],
) -> Result<Option<Vec<FundingEventRow>>, MetaIndexPanic> {
    if !sink {
        return Ok(None);
    }
    funding_event_rows(meta, records).map(Some)
}
