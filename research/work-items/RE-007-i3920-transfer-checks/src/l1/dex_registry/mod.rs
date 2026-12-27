mod clearinghouses;
use crate::qtys::{Ntl, Usd};
use crate::Address;
use std::hint::black_box;

pub struct Limits {
    pub rows: Vec<u64>,
    pub rest: [u64; 31],
    pub cap: Usd,
    pub more: [u64; 3],
    pub used: Ntl,
}

#[repr(C)]
pub struct Dex {
    pub head: [u64; 11],
    pub collateral: usize,
    pub rest: [u64; 99],
    pub limits: Option<Limits>,
    pub tail: [u64; 11],
    pub byte: u8,
    pub isolated: bool,
}

pub struct Registry {
    pub dexes: Vec<Dex>,
}

impl Dex {
    /// 0x4479470
    #[inline(never)]
    pub fn net_value(&self, user: Address, mode: u32) -> Ntl {
        black_box((self, &user, mode));
        black_box(Ntl(0))
    }

    /// 0x447c3b0
    #[inline(never)]
    pub fn value_mode(&self, user: &Address, mode: u32, isolated: bool) -> Ntl {
        black_box((self, user, mode, isolated));
        black_box(Ntl(0))
    }

    /// 0x446bdd0
    #[inline(never)]
    pub fn available(&self, user: &Address) -> Usd {
        black_box((self, user));
        black_box(Usd(0))
    }

    pub fn covers(&self, user: &Address, usd: Usd) -> bool {
        self.available(user) >= Ntl::from(usd).floor()
    }

    #[inline]
    pub fn room(&self) -> Option<Usd> {
        self.limits.as_ref().map(|l| (Ntl::from(l.cap) - l.used).floor())
    }
}
