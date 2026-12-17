//! Physical suppression lookups before spot valuation in #115 0x3bf61d0.
use crate::{spot_routes::SpotRoutes, vlm::SpotQuote};
#[path = "../../node115-u64-key-hash/lib.rs"]
mod hash;

/// Resolved index for one of the three row slices in SpotRoutes.
/// Bucket i is the word at control_pointer - 8*(i+1). Include the
/// trailing control group, including any padding on short tables.
#[derive(Clone, Copy)]
pub struct SpotIndex<'a> {
    pub controls: &'a [u8],
    pub buckets: &'a [usize],
    pub seeds: [u64; 2],
}

#[derive(Debug, PartialEq, Eq)]
pub enum IndexError {
    InvalidTable,
    Candidate { index: usize, count: usize },
}

fn word(row: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(row[at..at + 8].try_into().unwrap())
}

impl SpotIndex<'_> {
    fn find<const N: usize>(
        &self,
        rows: &[[u8; N]],
        key: u64,
        at: usize,
        value: usize,
    ) -> Result<Option<u64>, IndexError> {
        Ok(self.find_row(rows, key, at)?.map(|row| word(row, value)))
    }

    // 0x3ed2180, 0x3ed2280 and 0x3ed2b10. Probe all matching lanes before
    // consulting the empty mask, even for an unaligned group.
    pub(crate) fn find_row<'a, const N: usize>(
        &self,
        rows: &'a [[u8; N]],
        key: u64,
        at: usize,
    ) -> Result<Option<&'a [u8; N]>, IndexError> {
        match rows {
            [] => return Ok(None),
            [one] => return Ok((word(one, at) == key).then_some(one)),
            _ => {}
        }
        let count = self.buckets.len();
        if !count.is_power_of_two() {
            return Err(IndexError::InvalidTable);
        }
        let hash = hash::fresh_hash(self.seeds[0], self.seeds[1], key);
        let mask = count - 1;
        let mut start = hash as usize & mask;
        for step in 1..=count.div_ceil(16) {
            let group = self
                .controls
                .get(start..start + 16)
                .ok_or(IndexError::InvalidTable)?;
            for (lane, &tag) in group.iter().enumerate() {
                if tag != (hash >> 57) as u8 {
                    continue;
                }
                let index = self.buckets[(start + lane) & mask];
                let row = rows.get(index).ok_or(IndexError::Candidate {
                    index,
                    count: rows.len(),
                })?;
                if word(row, at) == key {
                    return Ok(Some(row));
                }
            }
            if group.contains(&255) {
                return Ok(None);
            }
            start = (start + 16 * step) & mask;
        }
        // Refuse a corrupt index with no terminal empty after one cycle.
        Err(IndexError::InvalidTable)
    }
}

impl SpotRoutes<'_> {
    /// Supply the indices at +88, +160 and +304 in that order.
    pub fn indexed_value(
        &self,
        indices: &[SpotIndex<'_>; 3],
        asset: u64,
        amount: u64,
        read: impl FnMut(u64) -> u64,
    ) -> Result<SpotQuote, IndexError> {
        if asset == 0 {
            return Ok(SpotQuote::Missing);
        }
        if let Some(first) = indices[0].find(self.first, asset, 8, 16)?
            && let Some(second) = indices[1].find(self.second, first, 8, 16)?
            && indices[2].find(self.records, second, 112, 48)? == Some(first)
        {
            return Ok(SpotQuote::Missing);
        }
        // The physical miss is authoritative. Do not rescan dormant rows.
        let active = SpotRoutes {
            first: &[],
            second: &[],
            records: &[],
            ..*self
        };
        Ok(active.value(asset, amount, read))
    }
}

#[cfg(test)]
mod tests;
