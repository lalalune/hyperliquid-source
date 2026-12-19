use crate::err::L1Err;
use crate::tracker::Tracker;
#[repr(C)]
pub struct PerpDex { pub pad0: [u8; 0x188], pub tracker: Tracker }
pub struct PerpDexes(pub Vec<PerpDex>);
impl PerpDexes {
    pub fn get(&self, dex: usize) -> &PerpDex {
        self.0.get(dex).ok_or(L1Err::UnknownPdi).unwrap()
    }
    pub fn get_mut(&mut self, dex: usize) -> &mut PerpDex {
        self.0.get_mut(dex).ok_or(L1Err::UnknownPdi).unwrap()
    }
}
