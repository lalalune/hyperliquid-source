#![forbid(unsafe_code)]
pub use bole_map::L1Map;
use std::hint::black_box;

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum BaseErr {
    E0 = 0, E1 = 1, E2 = 2, E3 = 3, E4 = 4, E5 = 5, E6 = 6,
    WeiToUsdc = 7, E8 = 8, MissingReserve = 9,
}

#[repr(C)]
pub struct Reserve {
    pub ltv: Option<u64>,
    pub price: u64,
    pub rest: [u64; 19],
}

#[repr(C)]
pub struct Reserves {
    pub map: L1Map<u64, Reserve>,
}

impl Reserves {
    pub fn reserve(&self, token: u64) -> Result<&Reserve, BaseErr> {
        self.map.get(&token).ok_or(BaseErr::MissingReserve)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BaseSide { Borrow = 0, Supply = 1 }

#[repr(C)]
pub struct BaseSideMap<T>(pub [T; 2]);

impl<T> std::ops::Index<BaseSide> for BaseSideMap<T> {
    type Output = T;
    #[inline]
    fn index(&self, s: BaseSide) -> &T { &self.0[s as usize] }
}

impl<T> BaseSideMap<T> {
    pub fn new_direct(mut f: impl FnMut(BaseSide) -> T) -> Self {
        Self([f(BaseSide::Borrow), f(BaseSide::Supply)])
    }
}

#[inline(never)]
pub fn keep_map(r: &Reserves, k: u64) -> u64 {
    black_box(r.reserve(k).map_or(0, |x| x.price))
}
