//! Asset reads at the entry division and final response stages of #115.
//! A stable context lets the repeated post-copy checks reuse the same row.
use selection::Selected;
use std::collections::BTreeMap;

pub struct Assets<'a> {
    pub group: u64,
    pub rows: &'a [[u8; 32]],
    /// Address tokens resolve to readable regions starting at the given byte.
    pub regions: &'a BTreeMap<u64, Vec<u8>>,
}

#[derive(Debug, PartialEq)]
pub enum Stop {
    EntryAsset,
    EntryDecimals,
    FinalAsset,
    /// Missing or short synthetic memory is a host error.
    InvalidRegion,
    Allocation,
}

#[derive(Debug, PartialEq)]
pub struct Asset {
    pub decimals: u8,
    /// Owned copy. Both native length words equal name.len().
    pub name: Box<[u8]>,
}

impl Assets<'_> {
    fn row(&self, p: &Selected) -> Option<&[u8; 32]> {
        if self.group != p.group {
            return None;
        }
        self.rows.get(p.index)
    }

    /// Called only after a successful entry division.
    pub fn entry_decimals(&self, p: &Selected) -> Result<u8, Stop> {
        let exponent = self.row(p).ok_or(Stop::EntryAsset)?[29];
        if exponent >= 7 {
            return Err(Stop::EntryDecimals);
        }
        Ok(exponent)
    }

    /// Called after tier selection, including when entry division was skipped.
    pub fn finish(&self, p: &Selected) -> Result<Asset, Stop> {
        let row = self.row(p).ok_or(Stop::FinalAsset)?;
        let len = usize::from_le_bytes(row[16..24].try_into().unwrap());
        let mut name = Vec::new();
        if len != 0 {
            let address = u64::from_le_bytes(row[8..16].try_into().unwrap());
            let bytes = self
                .regions
                .get(&address)
                .and_then(|r| r.get(..len))
                .ok_or(Stop::InvalidRegion)?;
            name.try_reserve_exact(len).map_err(|_| Stop::Allocation)?;
            name.extend_from_slice(bytes);
        }
        Ok(Asset {
            decimals: row[29],
            name: name.into_boxed_slice(),
        })
    }
}
