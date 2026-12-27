//! The list of perp DEX states, as far as the row collector reads it.
#[repr(C)]
pub struct PerpInfo {
    pub name: String,
    pub rest: u64,
}
/// Perp metadata at the start of a DEX state.
#[repr(C)]
pub struct Meta {
    pub infos: Vec<PerpInfo>,
    pub p18: [u64; 7],
    pub dex: usize,
}
impl Meta {
    pub fn get(&self, asset: usize) -> Option<&PerpInfo> {
        let (dex, index) = (asset / 10_000, asset % 10_000);
        if dex == self.dex { self.infos.get(index) } else { None }
    }
    /// The name of an asset, empty if this DEX does not have it.
    pub fn name(&self, asset: usize) -> String {
        let mut name = String::new();
        if let Some(info) = self.get(asset) {
            name = info.name.clone();
        }
        name
    }
}
/// State of one perp DEX, 0x510 bytes.
#[repr(C)]
pub struct Dex {
    pub meta: Meta,
    pub p58: [u64; (0x510 - 0x58) / 8],
}
pub struct Dexs(pub Vec<Dex>);
