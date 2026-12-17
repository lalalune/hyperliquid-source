//! Indexed path of the batch metadata lookup (0x3c087b0).

use super::{AssetLinks, batch_asset_key, batch_pair};

#[path = "../../node115-u64-key-hash/lib.rs"]
mod hash;

/// Compact row projections in the same order as the native vector.
/// For multi-row tables supply the original control bytes including
/// the trailing group mirror. Bucket zero is the word just before ctrl.
pub struct LinkTable<'a, const N: usize> {
    pub rows: &'a [[u64; N]],
    pub seeds: [u64; 2],
    pub controls: &'a [u8],
    pub buckets: &'a [usize],
}

#[derive(Debug, PartialEq, Eq)]
pub enum LookupError {
    PairIndex,
    /// Candidate index outside the vector, a native bounds stop.
    RowIndex,
    /// Invalid projection or a full probe cycle without an empty lane.
    InvalidTable,
}

impl<const N: usize> LinkTable<'_, N> {
    // Both projections have their lookup key in column zero.
    fn find(&self, key: u64) -> Result<Option<[u64; N]>, LookupError> {
        use LookupError::*;
        match self.rows {
            [] => return Ok(None),
            [row] => return Ok((row[0] == key).then_some(*row)),
            _ => {}
        }
        let count = self.buckets.len();
        if !count.is_power_of_two() {
            return Err(InvalidTable);
        }
        let hash = hash::fresh_hash(self.seeds[0], self.seeds[1], key);
        let tag = (hash >> 57) as u8;
        let mask = count - 1;
        let mut start = hash as usize & mask;
        // Triangular group offsets visit each group once for power-of-two
        // capacities. The bound only affects malformed, unterminated tables.
        for step in 1..=count.div_ceil(16) {
            let group = self.controls.get(start..start + 16).ok_or(InvalidTable)?;
            for (lane, &control) in group.iter().enumerate() {
                if control == tag {
                    let index = self.buckets[(start + lane) & mask];
                    let row = self.rows.get(index).ok_or(RowIndex)?;
                    if row[0] == key {
                        return Ok(Some(*row));
                    }
                }
            }
            if group.contains(&0xff) {
                return Ok(None);
            }
            start = (start + step * 16) & mask;
        }
        Err(InvalidTable)
    }
}

/// Same fields as AssetLinks, including the two independent indices.
/// Token rows project +8/+16 of stride 24. Side rows project
/// +152/+24/+56 of stride 160. Only valid native pointers are modeled.
pub fn indexed_asset_key(
    record: &[u8; 64],
    pairs: &[[u64; 2]],
    tokens: &LinkTable<'_, 2>,
    sides: &LinkTable<'_, 3>,
) -> Result<Option<String>, LookupError> {
    let Some(pair) = batch_pair(record) else {
        return Ok(None);
    };
    let [base, _] = *pairs.get(pair as usize).ok_or(LookupError::PairIndex)?;
    let token = tokens.find(base)?;
    let sides = match token {
        Some([_, id]) => sides.find(id)?,
        None => None,
    };
    batch_asset_key(record, pairs, AssetLinks { token, sides }).map_err(|_| LookupError::PairIndex)
}
