//! Perp metadata portion of clearinghouse registration at 0x3c42130.
use super::Pdi;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetRecord {
    pub name: Vec<u8>,
    pub key: u32,
    pub flag: u8,
    pub decimals: u8,
}

#[derive(Debug)]
pub struct AssetMetadata {
    pub pdi: Pdi,
    pub records: Vec<AssetRecord>,
}

/// Only initialized payload fields are represented.
#[derive(Debug, PartialEq, Eq)]
pub enum AssetFailure<E> {
    NameLength(usize),
    Count(usize),
    Duplicate(Vec<u8>),
    Decimals,
    UnknownKey(u32),
    ValueLength,
    Parse(E),
    RolledBack,
}

impl<E> AssetFailure<E> {
    pub fn tag(&self, parse_tag: impl FnOnce(&E) -> u16) -> u16 {
        match self {
            Self::NameLength(_) | Self::ValueLength => 0x158,
            Self::Count(_) => 0x64,
            Self::Duplicate(_) => 0x3e,
            Self::Decimals => 0x41,
            Self::UnknownKey(_) => 0x16a,
            Self::Parse(e) => parse_tag(e),
            Self::RolledBack => 0x152,
        }
    }
}

// The 32-byte name record is moved as a unit by 0x3d16b20.
#[inline(never)]
fn append_asset_record(records: &mut Vec<AssetRecord>, record: AssetRecord) {
    records.push(record);
}

impl AssetMetadata {
    /// Supply the key lookup and the two external conversions. A parse
    /// rejection is forwarded. A failed or zero conversion loses its error
    /// and removes the new name before returning 0x152.
    pub fn register<E>(
        &mut self,
        record: AssetRecord,
        value: &[u8],
        contains_key: impl FnOnce(u32) -> bool,
        parse: impl FnOnce(&[u8]) -> Result<[u8; 16], E>,
        convert: impl FnOnce([u8; 16], u32, u8) -> Option<u64>,
    ) -> Result<[u64; 2], AssetFailure<E>> {
        use AssetFailure::*;
        let n = self.records.len();
        if record.name.len() > 100 {
            return Err(NameLength(record.name.len()));
        }
        if n >= 10_000 {
            return Err(Count(n));
        }
        if self.records.iter().any(|r| r.name == record.name) {
            return Err(Duplicate(record.name));
        }
        if record.decimals > 6 {
            return Err(Decimals);
        }
        if record.key >= 50 && !contains_key(record.key) {
            return Err(UnknownKey(record.key));
        }
        if value.len() > 100 {
            return Err(ValueLength);
        }
        let context = parse(value).map_err(Parse)?;
        append_asset_record(&mut self.records, record);
        let pdi = self.pdi.0 as u64;
        let id = pdi.saturating_mul(10_000).saturating_add(n as u64);
        let index = (id % 10_000) as usize;
        if id / 10_000 == pdi {
            if let Some(row) = self.records.get(index) {
                if let Some(v) = convert(context, 2, 6 - row.decimals).filter(|&v| v != 0) {
                    return Ok([id, v]);
                }
            }
        }
        self.records.pop();
        Err(RolledBack)
    }
}
