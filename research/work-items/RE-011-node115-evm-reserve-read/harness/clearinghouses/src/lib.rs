//! Perp DEX table stand-ins. Row offsets and strides are observed; names are descriptive.
#![forbid(unsafe_code)]
use errors::NodeError;

#[repr(C)]
pub struct OracleRow {
    pub oracle: u64,
    pub unread_08: [u64; 3],
    pub mark: u64,
    pub unread_28: [u64; 7],
}
#[repr(C)]
pub struct Dex {
    pub unread_000: [u64; 2],
    pub asset_count: usize,
    pub unread_018: [u64; 38],
    pub rows: Vec<OracleRow>,
    pub unread_160: [u64; 118],
}
const _: () = assert!(size_of::<Dex>() == 0x510 && std::mem::offset_of!(Dex, rows) + 8 == 0x150);

pub struct Clearinghouses(pub Vec<Dex>);
impl Clearinghouses {
    pub fn get(&self, dex: usize) -> Result<&Dex, NodeError> {
        self.0.get(dex).ok_or(NodeError::MissingIndex)
    }
    pub fn dex(&self, dex: usize) -> &Dex {
        self.get(dex).unwrap()
    }
    pub fn locate(&self, asset: u64) -> (&Dex, usize) {
        (
            self.dex((asset / 10_000) as usize),
            (asset % 10_000) as usize,
        )
    }
}
