use super::*;

#[repr(C)]
#[derive(Default)]
pub struct Account {
    pub positions: L1Map<u64, Position>,
    pub y: [u64; 11],
}
impl Account {
    pub fn position(&self, asset: u64) -> Option<&Position> {
        self.positions.get(&asset)
    }
}
