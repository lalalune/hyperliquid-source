use bv_base::l1_map::L1Map;
use bv_qtys::Units;
#[derive(Clone)]
pub struct Side {
    pub total: Units,
    pub cap: Units,
    pub user_cap: Units,
    pub index: u64,
}
pub type Sides = [Side; 2];
#[derive(Clone, Copy)]
pub struct Curve {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
}
#[derive(Clone, Copy)]
pub struct Time {
    pub day: i32,
    pub secs: u32,
    pub frac: u32,
}
#[derive(Clone)]
pub struct Reserve {
    pub updated: Time,
    pub cash: Units,
    pub fee: Units,
    pub pending: u64,
    pub w30: Option<std::num::NonZeroU64>,
    pub w38: Option<std::num::NonZeroU64>,
    pub sides: Sides,
    pub curve: Curve,
    pub price: std::num::NonZeroU64,
    pub ltv: Option<u64>,
}
const _: () = {
    use std::mem::offset_of as o;
    assert!(
        o!(Reserve, ltv) == 0
            && o!(Reserve, price) == 0x10
            && o!(Reserve, cash) == 0x18
            && o!(Reserve, sides) == 0x40
            && o!(Reserve, curve) == 0x80
            && o!(Reserve, updated) == 0xa0
    );
};
impl Reserve {
    pub fn side(&mut self, borrow: bool) -> &mut Side {
        if borrow {
            &mut self.sides[0]
        } else {
            &mut self.sides[1]
        }
    }
}
#[repr(C)]
pub struct Reserves {
    pub map: L1Map<u64, Reserve>,
    pub rate: u64,
    pub capped: bool,
}
pub struct Missing;
impl Reserves {
    #[inline]
    pub fn get(&self, token: u64) -> Result<&Reserve, Missing> {
        self.map.get(&token).ok_or(Missing)
    }
}
