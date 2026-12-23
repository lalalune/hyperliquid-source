//! Metadata of the perpetual assets of one dex. The node's panic locations of the two checked steps are
//! `l1/src/perp_meta.rs:163:38` (the `unwrap` in `sz_decimals`) and `:287:28` (the subtraction in `px_to_f64`).
pub struct AssetInfo {
    pub name: String,
    pub words: [u8; 5],
    pub sz_decimals: u8,
}
const _: [(); 0x20] = [(); std::mem::size_of::<AssetInfo>()];

#[repr(C)]
pub struct Meta {
    pub universe: Vec<AssetInfo>,
    pub words: [u64; 7],
    pub dex: usize,
}
const _: [(); 0x50] = [(); std::mem::offset_of!(Meta, dex)];

const POWERS: [f64; 256] = {
    let mut powers = [1.; 256];
    let mut i = 1;
    while i < 256 {
        powers[i] = powers[i - 1] * 10.;
        i += 1;
    }
    powers
};

impl Meta {
    /// An asset id is `10000 * dex + local index`.
    fn get(&self, asset: usize) -> Option<&AssetInfo> {
        if asset / 10_000 != self.dex {
            return None;
        }
        self.universe.get(asset % 10_000)
    }
    pub fn name(&self, asset: usize) -> String {
        self.get(asset).map(|info| info.name.clone()).unwrap_or_default()
    }
    fn sz_decimals(&self, asset: usize) -> u8 {
        self.get(asset).unwrap().sz_decimals
    }
    pub fn sz_to_f64(&self, asset: usize, sz: u64) -> f64 {
        sz as f64 / POWERS[self.sz_decimals(asset) as usize]
    }
    pub fn px_to_f64(&self, asset: usize, px: u64) -> f64 {
        px as f64 / POWERS[(6 - self.sz_decimals(asset)) as usize]
    }
}
