use crate::map::SmallMap;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Position {
    pub words: [u64; 2],
    pub size: i64,
    pub more: [u64; 5],
}

#[repr(C)]
pub struct Account {
    pub positions: SmallMap<u64, Position>,
    pub rest: [u64; 11],
}

impl Account {
    pub fn position(&self, asset: u64) -> Option<&Position> {
        self.positions.get(&asset)
    }
}
