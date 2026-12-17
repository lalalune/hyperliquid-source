#[derive(Clone, Copy)]
pub enum Leverage {
    Cross(u32),
    Isolated(u32, i64),
}

/// The byte at +1c of an asset row. Only the last variant is tested here.
#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Mode {
    M0,
    M1,
    M2,
}

#[repr(C)]
pub struct AssetRow {
    pub words: [u64; 3],
    pub word_18: u32,
    pub mode: Mode,
}

/// The assets of one dex.
#[repr(C)]
pub struct Meta {
    pub assets: Vec<AssetRow>,
    pub words: [u64; 7],
    pub dex: u64,
    pub last: u64,
}

impl Meta {
    #[inline(always)]
    pub fn get(&self, asset: u64) -> Option<&AssetRow> {
        let local = asset % 10_000;
        if asset / 10_000 != self.dex {
            return None;
        }
        self.assets.get(local as usize)
    }
}

#[repr(C)]
pub struct OracleRow {
    pub prefix: [u64; 4],
    pub mark: u64,
    pub suffix: [u64; 7],
}
