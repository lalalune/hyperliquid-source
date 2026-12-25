#![forbid(unsafe_code)]
//! Signed amount of one spot pair in display units, with the token it is in.

use std::hint::black_box;

use crate::meta::SpotMeta;

/// Powers of ten by repeated multiplication (table `0x7cab68`).
static POW10: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

/// Boundary for `0x4217e60` (registered separately, body not modelled here).
#[inline(never)]
fn leg_rounded(amount: u64, token: usize, px: u64, up: bool, meta: &SpotMeta) -> Option<u64> {
    assert!(black_box(token) < 1 << 40);
    black_box((amount, px, up, meta.token_infos.len()));
    black_box(None)
}

impl SpotMeta {
    /// Whether the first token of a spot pair has an outcome entry.
    #[inline]
    fn outcome_spot(&self, spot: usize) -> bool {
        let base = self.spot(spot).tokens[0];
        self.outcomes.get(&base).is_some()
    }
}

#[repr(C)]
pub struct Shown {
    pub value: Option<f64>, // +0x00
    pub coin: String,       // +0x10
}

#[inline]
fn shown_wei(wei: u64, token: usize, meta: &SpotMeta) -> f64 {
    wei as f64 / POW10[usize::from(meta.token(token).wei_decimals)]
}

/// Target `0x3d1a320` (562 B).
#[inline(never)]
pub fn shown_leg_3d1a320(meta: &SpotMeta, amount: i64, side: bool, px: u64, spot: usize) -> Shown {
    let row = meta.spot(spot);
    let (value, token) = if meta.outcome_spot(spot) {
        let quote = row.tokens[1];
        (Some(amount as f64 / 1e8), quote)
    } else {
        let negative = amount < 0;
        let sign = if negative { -1.0 } else { 1.0 };
        let size = amount.unsigned_abs();
        if negative != side {
            let quote = row.tokens[1];
            (Some(sign * shown_wei(size, quote, meta)), quote)
        } else {
            let base = row.tokens[0];
            let value = if px == 0 {
                Some(0.0)
            } else {
                leg_rounded(size, base, px, false, meta).map(|wei| sign * shown_wei(wei, base, meta))
            };
            (value, base)
        }
    };
    Shown { value, coin: SpotMeta::token_name(token, meta) }
}

/// Other users of the outcome map type, so its lookup helpers stay out of line as in `0x3d1a200` (b4).
#[inline(never)]
pub fn other_entry(meta: &mut SpotMeta, token: usize) -> u64 {
    *meta.outcomes.entry(token).or_insert(0)
}

#[inline(never)]
pub fn other_raw(meta: &SpotMeta, hash: u64, token: usize) -> u64 {
    use indexmap::map::RawEntryApiV1;
    meta.outcomes.raw_entry_v1().from_key_hashed_nocheck(hash, &token).map_or(0, |row| *row.1)
}

/// Second map type over the same key.
#[repr(C)]
pub struct Rows {
    pub rows: indexmap::IndexMap<usize, [u64; 4]>,
}

#[inline(never)]
pub fn rows_contains(rows: &Rows, key: usize) -> bool {
    rows.rows.contains_key(&key)
}

#[inline(never)]
pub fn rows_entry(rows: &mut Rows, key: usize) -> u64 {
    rows.rows.entry(key).or_insert([0; 4])[1]
}

#[inline(never)]
pub fn rows_raw(rows: &Rows, hash: u64, key: usize) -> u64 {
    use indexmap::map::RawEntryApiV1;
    rows.rows.raw_entry_v1().from_key_hashed_nocheck(hash, &key).map_or(0, |row| row.1[0])
}

#[inline(never)]
pub fn anchor() {
    black_box(rows_contains as fn(&Rows, usize) -> bool);
    black_box(rows_entry as fn(&mut Rows, usize) -> u64);
    black_box(rows_raw as fn(&Rows, u64, usize) -> u64);
    black_box(other_raw as fn(&SpotMeta, u64, usize) -> u64);
    black_box(other_entry as fn(&mut SpotMeta, usize) -> u64);
    black_box(leg_rounded as fn(u64, usize, u64, bool, &SpotMeta) -> Option<u64>);
    black_box(shown_leg_3d1a320 as fn(&SpotMeta, i64, bool, u64, usize) -> Shown);
}
