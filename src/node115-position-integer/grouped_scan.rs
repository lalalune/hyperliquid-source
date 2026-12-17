//! Grouped position continuation after the tier descriptor lookup, flat form.
//! The selected mark and the two lookup results must describe one snapshot.
use asset::Assets;
use margin_leaf_a::margin_leaf_a;
use node115_margin_range::{Ring, Row};
use node115_risk_candidate_scan::{ring_rows, scan, scan_base};
use selection::Selected;

#[derive(Debug, PartialEq)]
pub enum Stop {
    InvalidInput,
    NoIncludedRow,
    ZeroScale,
    Group,
    Index,
    NegativeWord,
}

/// The caller has checked the signed product and entry guards. Canonical
/// head and sorted live keys are host admission requirements. Diagnostics
/// for subtraction borrow and signed saturation are assumed to return.
pub fn flat(
    position: &Selected,
    slots: &[Row],
    head: usize,
    live: usize,
    assets: &Assets<'_>,
    helper: i64,
) -> Result<Option<f64>, Stop> {
    let word = position.scan_word.ok_or(Stop::InvalidInput)?;
    let quantity = position.size.get();
    let held = i64::try_from(position.mark)
        .ok()
        .and_then(|mark| quantity.checked_mul(mark))
        .ok_or(Stop::InvalidInput)?;
    let ring = Ring::new(slots, head, live).map_err(|_| Stop::InvalidInput)?;
    let rows = ring_rows(slots, head, live).ok_or(Stop::InvalidInput)?;
    let amount = held.unsigned_abs();
    let last = ring.through(amount).selected.ok_or(Stop::NoIncludedRow)?;
    let adjustment =
        margin_leaf_a(amount, last.divisor, last.offset, || {}).map_err(|_| Stop::ZeroScale)?;
    // At most 2^62 since amount <= 2^63 and the denominator is doubled.
    let base = scan_base(helper, word, adjustment as i64).map_err(|_| Stop::InvalidInput)?;
    // A selected row proves a nonempty collection. The collector emits
    // only tags 0/1 and Selected guarantees a nonzero quantity.
    if position.group != assets.group {
        return Err(Stop::Group);
    }
    let decimals = assets.rows.get(position.index).ok_or(Stop::Index)?[29];
    scan(&rows, base, held, quantity, decimals).map_err(|_| Stop::NegativeWord)
}
