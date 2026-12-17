use crate::map::AssetMap;
use crate::meta::Leverage;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Position {
    pub leverage: Leverage,
    pub size: i64,
    pub words: [u64; 3],
    pub word_30: u64,
    pub last: u64,
}

#[repr(C)]
pub struct Account {
    pub positions: AssetMap<Position>,
    pub rest: [u64; 11],
}

impl Account {
    pub fn position(&self, asset: u64) -> Option<&Position> {
        self.positions.get(&asset)
    }
}
