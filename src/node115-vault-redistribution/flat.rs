//! Flat temporary-map path of #115 0x44ad9e0 after selected-key staging.
#![forbid(unsafe_code)]

fn normalize(numerator: f64, denominator: f64) -> f64 {
    // A nonzero clamped integer gives at least 1e-6, above the 1e-15 guard.
    if denominator == 0.0 || !numerator.is_finite() || numerator < 1e-7 {
        return 0.0;
    }
    let ratio = numerator / denominator;
    if ratio.is_finite() {
        ratio
    } else {
        0.0
    }
}

/// Yield the key and first payload word to store for each live flat staging row
/// in #115 traversal order. The selected delta must already be in the staged
/// numerator. The units here determine only the common denominator.
///
/// Supply initialized slot images in physical order, including any unused slots.
/// Only live slots are read. The caller handles destination lookup and insertion.
/// Invalid ring metadata returns None as a local safety check. An empty walk
/// ignores the head because the native count check precedes any slot access.
pub fn flat_writebacks(
    slots: &[[u8; 32]],
    head: usize,
    count: usize,
    prior_units: i64,
    delta_units: i64,
) -> Option<impl Iterator<Item = ([u8; 20], f64)> + '_> {
    if count > slots.len() || (count != 0 && head >= slots.len()) {
        return None;
    }
    let (prefix, suffix) = slots.split_at(if count == 0 { 0 } else { head });
    let scale = prior_units.saturating_add(delta_units).max(0) as f64 / 1_000_000.0;
    Some(suffix.iter().chain(prefix).take(count).map(move |slot| {
        let key = slot[..20].try_into().unwrap();
        let staged = f64::from_le_bytes(slot[24..].try_into().unwrap());
        (key, normalize(staged, scale))
    }))
}
