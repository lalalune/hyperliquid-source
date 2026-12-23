//! Spot gate over borrowed Linux #115 entry arrays. The caller supplies the
//! exclusion decision and the two map-specific hashes for the queried keys.
use super::{Decision, band, status};

/// Index words in increasing memory order immediately before control byte 0.
/// Controls include the trailing bytes needed for an unaligned 16-byte group.
pub struct Probe<'a> {
    pub hash: u64,
    pub indices: &'a [u64],
    pub controls: &'a [u8],
}

pub struct Entries<'a, const WIDTH: usize> {
    pub rows: &'a [[u8; WIDTH]],
    /// Ignored on the native zero and single entry fast paths.
    pub probe: Option<Probe<'a>>,
}

pub struct Metadata<'a> {
    pub tokens: &'a [[u8; 32]],
    pub excluded: &'a [u64],
    pub routes: Entries<'a, 24>,
    pub available: Entries<'a, 160>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    TokenIndex,
    EntryIndex(u64),
    /// Missing or malformed snapshot, including an exhausted probe cycle.
    InvalidTable,
}

fn word(row: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(row[offset..offset + 8].try_into().unwrap())
}

impl<const WIDTH: usize> Entries<'_, WIDTH> {
    fn find(&self, key: u64, offset: usize) -> Result<Option<&[u8; WIDTH]>, Error> {
        match self.rows {
            [] => return Ok(None),
            [row] => return Ok((word(row, offset) == key).then_some(row)),
            _ => {}
        }
        let table = self.probe.as_ref().ok_or(Error::InvalidTable)?;
        let count = table.indices.len();
        if !count.is_power_of_two() {
            return Err(Error::InvalidTable);
        }
        let mask = count - 1;
        let tag = (table.hash >> 57) as u8;
        let mut start = table.hash as usize & mask;
        // Triangular increments visit each group once for power-of-two tables.
        for step in 1..=count.div_ceil(16) {
            let group = table
                .controls
                .get(start..start + 16)
                .ok_or(Error::InvalidTable)?;
            for (lane, &control) in group.iter().enumerate() {
                if control == tag {
                    let bucket = (start + lane) & mask;
                    let index = table.indices[mask - bucket];
                    let row = self
                        .rows
                        .get(index as usize)
                        .ok_or(Error::EntryIndex(index))?;
                    if word(row, offset) == key {
                        return Ok(Some(row));
                    }
                }
            }
            if group.contains(&0xff) {
                return Ok(None);
            }
            start = (start + step * 16) & mask;
        }
        Err(Error::InvalidTable)
    }
}

/// Hash inputs correspond to the token key and the resolved route value,
/// respectively. Rows and controls must describe the same stable snapshot.
pub fn spot(meta: &Metadata<'_>, index: usize, a: u64, b: u64, p: f64) -> Result<Decision, Error> {
    let key = word(meta.tokens.get(index).ok_or(Error::TokenIndex)?, 0);
    if meta.excluded.contains(&key) {
        return Ok(status(0x195));
    }
    let Some(route) = meta.routes.find(key, 8)? else {
        return Ok(band(a, b, p));
    };
    if meta.available.find(word(route, 16), 152)?.is_none() {
        return Ok(status(0x195));
    }
    Ok(status(if a <= 99_999_000 { 0x1a2 } else { 0x100 }))
}
