//! Node #115 oracle price write loop 0x2d193f0 (twin 0x5180e40) and the mark-override pass
//! 0x38bb330 (`RE-007`, acceptance issue #3916).
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//! Evidence: `research/work-items/RE-007-i3916-risk-oracle-price-write/` (the #115 bytes of
//! 0x2d193f0 and 0x38bb330 interpreted on recorded vectors; `vectors.tsv`).
//!
//! Observed layout. Each asset row is 0x60 bytes: three 0x20-byte slots at +0x00, +0x20 and
//! +0x40, one per input list (list `k` writes slot `k`). A slot holds the price (+0x00), a
//! second price the loop compares against (+0x08, named `daily` after the message text) and a
//! 12-byte timestamp (+0x10..+0x1c) that the loop only copies. The kind byte that selects slot
//! 1 is the one that gets the 1% clamp; the message text names it `kind`, and the native
//! OracleKind labels (`Spot`, `Mark`, `ExternalPerp`) put `Mark` at 1. Names are inferred.
//!
//! Not modelled here: the price computation 0x38b97a0 (passed in as a closure; see
//! [`crate::oracle_compute`]), the batch pass
//! 0x38bb870 (its result is passed in as [`Guard::Absent::held`]), the slot +0x40 pass
//! 0x38ba5d0 and the call 0x162a290 (both only counted), and message text (the values given
//! to the formatter are returned instead).

use std::collections::BTreeSet;

/// Twelve bytes copied into a slot from the update (`[u32; 3]` as stored).
pub type Stamp = [u32; 3];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriceSlot {
    pub px: u64,
    pub daily_px: u64,
    pub time: Stamp,
}

/// One 0x60-byte oracle row: slots at +0x00, +0x20, +0x40.
pub type PriceRow = [PriceSlot; 3];

/// The configuration behind update word +0x40 (`[cfg] == i64::MIN` is `Absent`).
#[derive(Clone, Debug, PartialEq)]
pub enum Guard {
    /// No configuration: the batch pass runs first and the prices are stored unchecked.
    /// `held` is the batch result: `(kind, asset)` entries whose price is not written.
    Absent { held: BTreeSet<(u8, u64)> },
    /// Daily band and 1% slot-1 clamp. `factor` is the word at +0xf8; `exempt` is the asset
    /// set at +0xb0, `None` when the word at +0x90 is `i64::MIN + 1`.
    Checked {
        factor: u64,
        exempt: Option<BTreeSet<u64>>,
    },
}

/// Fields read from the perp metadata at update word +0x48.
#[derive(Clone, Copy, Debug)]
pub struct PerpMeta<'a> {
    /// +0x50.
    pub dex: u64,
    /// Byte +0x1d of each 32-byte entry at +0x08/+0x10.
    pub sz_decimals: &'a [u8],
}

/// Values handed to the formatter (template at 0x436aa3 or 0x438d39). Prices are
/// `raw as f64 / 10^(6 - sz_decimals)`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PriceNote {
    /// `Price moved too far asset= kind= previous_price= new_price= daily_price=`
    MovedTooFar {
        asset: u32,
        kind: u8,
        previous: f64,
        new: f64,
        daily: f64,
    },
    /// `Price moved too far, new price is clamped asset= kind= previous_price= new_price=
    /// clamped_price= daily_price=`
    Clamped {
        asset: u32,
        kind: u8,
        previous: f64,
        new: f64,
        clamped: f64,
        daily: f64,
    },
}

/// Panics reached on #115 (Location records).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WritePanic {
    /// `l1/src/perp_meta.rs:163:38`: asset not in this DEX's metadata.
    PerpMeta163,
    /// `l1/src/perp_meta.rs:287:28`: szDecimals above 6.
    PerpMeta287,
}

/// The optional first and last issue stamps at oracle +0x198 and +0x1a4; word 0 == 0 is None.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssueWindow {
    pub first: Stamp,
    pub last: Stamp,
}

pub struct Update<'a> {
    /// The three 24-byte Vecs behind update word +0x38, entries `(asset, px)`.
    pub lists: [&'a [(u64, u64)]; 3],
    pub guard: &'a Guard,
    /// Keys of the map at oracle +0x130, in key order with their prices.
    pub mark_override: &'a [(u64, u64)],
    pub meta: PerpMeta<'a>,
    /// Update words +0x68, +0x6c, +0x70.
    pub time: Stamp,
    /// Length of the caller's message Vec (update word +0x60) before the loop.
    pub pending_messages: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Outcome {
    pub notes: Vec<PriceNote>,
    /// Whether 0x162a290 was called (messages exist and the guard is absent).
    pub notified: bool,
}

/// rodata 0x458d10.
pub const NO_CLAMP_LIMIT: f64 = 0.010000000000001;
/// rodata 0x458e60 and 0x458e48.
pub const CLAMP: f64 = 0.01;
/// rodata 0x5ed748: 10^0 .. 10^6 as indexed by `6 - sz_decimals`.
const POW10: [f64; 7] = [1.0, 10.0, 100.0, 1e3, 1e4, 1e5, 1e6];

/// Asset id in messages: local ids as is, others plus 100000 (u32), `u32::MAX` beyond.
pub fn display_asset(asset: u64) -> u32 {
    if asset <= 9999 {
        asset as u32
    } else if asset <= 99_899_999 {
        (asset + 100_000) as u32
    } else {
        u32::MAX
    }
}

fn meta_check(meta: &PerpMeta, asset: u64) -> Result<(), WritePanic> {
    if asset / 10000 == meta.dex && ((asset % 10000) as usize) < meta.sz_decimals.len() {
        Ok(())
    } else {
        Err(WritePanic::PerpMeta163)
    }
}

/// `meta_check` must hold first.
fn scale(meta: &PerpMeta, asset: u64) -> Result<f64, WritePanic> {
    let sz = meta.sz_decimals[(asset % 10000) as usize];
    if sz > 6 {
        return Err(WritePanic::PerpMeta287);
    }
    Ok(POW10[(6 - sz) as usize])
}

/// Whether `new` stays within `[daily / factor, daily * factor]` as #115 compares it
/// (0x2d199e3..0x2d19a6c; NaN ratios pass).
pub fn within_daily_band(new: u64, daily: u64, factor: u64) -> bool {
    let ratio = new as f64 / daily as f64;
    let factor = factor as f64;
    !(factor < ratio) && !(ratio < 1.0 / factor)
}

/// The slot-1 store value (0x2d19ab2..0x2d19c19): `None` when within the 1% limit (store
/// `new`), else the clamped price.
pub fn clamp_mark(previous: u64, new: u64) -> Option<u64> {
    let prev = previous as f64;
    let delta = new as f64 / prev + -1.0;
    if NO_CLAMP_LIMIT >= delta.abs() {
        return None;
    }
    let delta = if delta.is_finite() {
        CLAMP.min((-CLAMP).max(delta))
    } else {
        delta
    };
    let px = ((delta + 1.0) * prev).round().max(0.0) as u64;
    Some(px.max(1))
}

/// Apply one update to `rows` the way 0x2d193f0 does, including the mark-override pass
/// 0x38bb330 and the issue window at oracle +0x198. `compute(kind, asset, px)` stands for
/// 0x38b97a0 ([`crate::oracle_compute::compute_price`]). On a panic the rows keep the writes made before it.
pub fn write_prices(
    rows: &mut [PriceRow],
    window: &mut IssueWindow,
    update: &Update,
    mut compute: impl FnMut(u8, u64, u64) -> u64,
) -> Result<Outcome, WritePanic> {
    let mut notes = Vec::new();
    let meta = &update.meta;
    for (kind, list) in update.lists.iter().enumerate() {
        let kind = kind as u8;
        for &(asset, input) in list.iter() {
            if kind == 1 && update.mark_override.iter().any(|&(key, _)| key == asset) {
                continue;
            }
            let index = (asset % 10000) as usize;
            if index >= rows.len() {
                continue;
            }
            let slot = &mut rows[index][kind as usize];
            if let Guard::Absent { held } = update.guard {
                if held.contains(&(kind, asset)) {
                    slot.time = update.time;
                    continue;
                }
            }
            let new = compute(kind, asset, input);
            let (factor, exempt) = match update.guard {
                Guard::Absent { .. } => {
                    slot.px = new;
                    slot.time = update.time;
                    continue;
                }
                Guard::Checked { factor, exempt } => (*factor, exempt),
            };
            let skip_band = exempt.as_ref().is_some_and(|set| set.contains(&asset));
            if !skip_band && !within_daily_band(new, slot.daily_px, factor) {
                meta_check(meta, asset)?;
                let p = scale(meta, asset)?;
                notes.push(PriceNote::MovedTooFar {
                    asset: display_asset(asset),
                    kind,
                    previous: slot.px as f64 / p,
                    new: new as f64 / p,
                    daily: slot.daily_px as f64 / p,
                });
                slot.time = update.time;
                continue;
            }
            meta_check(meta, asset)?;
            let stored = if kind == 1 {
                match clamp_mark(slot.px, new) {
                    None => new,
                    Some(clamped) => {
                        let p = scale(meta, asset)?;
                        notes.push(PriceNote::Clamped {
                            asset: display_asset(asset),
                            kind,
                            previous: slot.px as f64 / p,
                            new: new as f64 / p,
                            clamped: clamped as f64 / p,
                            daily: slot.daily_px as f64 / p,
                        });
                        clamped
                    }
                }
            } else {
                new
            };
            slot.px = stored;
            slot.time = update.time;
        }
    }
    // 0x38bb330: the override prices replace slot 1, then the asset must be in the metadata.
    for &(asset, px) in update.mark_override {
        let index = (asset % 10000) as usize;
        if index >= rows.len() {
            continue;
        }
        rows[index][1].px = px;
        rows[index][1].time = update.time;
        meta_check(meta, asset)?;
        scale(meta, asset)?;
    }
    let mut notified = false;
    if update.pending_messages + notes.len() == 0 {
        window.first[0] = 0;
        window.last[0] = 0;
    } else if matches!(update.guard, Guard::Absent { .. }) {
        if window.first[0] == 0 {
            window.first = update.time;
        }
        window.last = update.time;
        notified = true;
    }
    Ok(Outcome { notes, notified })
}

/// The daily roll at the second new-day test of begin_block (0x2be254c..0x2be28ee in
/// 0x2bdf8f0; the same code at 0x54b934c in 0x54b66b0 and 0x54acba9 in 0x54a9c70).
/// `last_day` and `today` are the packed chrono date words at begin_block state +0x6c and
/// +0x60, compared as signed words. When the stored day is earlier, every slot of every row of
/// every perp dex (in registry order) gets `daily_px = px`; the stamps are not touched. This
/// is the only runtime writer of the slot word +0x08 besides asset registration 0x446bf60,
/// which sets `px` and `daily_px` to the same initial price. Returns whether the roll ran.
///
/// Evidence: `research/work-items/RE-007-i3916-risk-oracle-daily-roll/`.
pub fn roll_daily(last_day: i32, today: i32, dexes: &mut [Vec<PriceRow>]) -> bool {
    if last_day >= today {
        return false;
    }
    for slot in dexes.iter_mut().flatten().flatten() {
        slot.daily_px = slot.px;
    }
    true
}
