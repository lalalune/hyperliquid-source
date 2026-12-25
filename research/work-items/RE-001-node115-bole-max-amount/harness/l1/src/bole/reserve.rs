//! Reserve record and the registry.
use crate::qtys::MathError;
use base::l1_map::L1Map;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Token(pub u64);

pub struct Side { pub total: u64, pub cap: u64, pub user_cap: u64, pub index: u64 }

/// 0xb0 bytes. The borrowed side is first.
pub struct Reserve {
    pub ltv: Option<u64>,
    pub price: u64,
    pub cash: u64,
    pub fee: u64,
    pub pending: u64,
    pub w30: u64,
    pub w38: u64,
    pub sides: [Side; 2],
    pub curve: [u64; 4],
    pub updated: (i32, u32, u32),
}

impl Reserve {
    #[inline]
    pub fn side(&self, borrow: bool) -> &Side { if borrow { &self.sides[0] } else { &self.sides[1] } }

    /// GOT 0x64e7848 (0x36a0fe0). Stand-in: the target itself.
    #[inline(never)]
    pub fn target_delta(&self, borrow: bool, target: u64) -> Result<u64, MathError> { black_box((self, borrow)); black_box(Ok(target)) }
}

pub struct Registry { pub reserves: L1Map<Token, Reserve>, pub param: u64, pub target_check: bool }

impl Registry {
    pub fn reserve(&self, token: u64) -> Option<&Reserve> { self.reserves.get(&Token(token)) }
    pub fn has(&self, token: u64) -> bool { self.reserves.contains_key(&Token(token)) }
}

pub trait Reserves { fn get(&self, token: u64) -> Option<&Reserve>; }
impl Reserves for Registry {
    #[inline]
    fn get(&self, token: u64) -> Option<&Reserve> { self.reserve(token) }
}
