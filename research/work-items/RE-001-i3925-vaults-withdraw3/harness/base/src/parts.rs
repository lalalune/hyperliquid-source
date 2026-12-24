use crate::*;
use std::panic::Location;

/// 16 bytes, alignment 4.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Decimal(pub [u32; 4]);
#[inline(never)]
pub fn parse_decimal(s: &str) -> Result<Decimal, L1Err> {
    boundary();
    black_box(s);
    if black_box(false) { Err(L1Err::V2) } else { Ok(black_box(Decimal([0; 4]))) }
}
#[inline(never)]
pub fn usd_units(x: &Decimal) -> Result<u64, L1Err> {
    boundary();
    black_box(x);
    if black_box(false) { Err(L1Err::V2) } else { Ok(black_box(1)) }
}
#[inline(never)]
pub fn parse_user(s: &str) -> Result<User, L1Err> {
    boundary();
    black_box(s);
    if black_box(false) { Err(L1Err::V2) } else { Ok(black_box(User([0; 20]))) }
}
#[inline(never)]
#[track_caller]
pub fn warn_overflow(what: Option<&u64>) {
    boundary();
    black_box((what, Location::caller()));
}
#[track_caller]
pub fn sat_add(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(x) => x,
        None => {
            warn_overflow(None);
            a.saturating_add(b)
        }
    }
}
#[inline(never)]
fn boundary1() {}
pub fn after(a: u64, b: u64) -> u64 {
    boundary1();
    a.checked_add(b).map_or(a.saturating_add(b), |x| { boundary1(); x })
}
/// 0x1560a40 reads a `LazyLock` pair; the result is not used by the handler.
#[inline(never)]
pub fn chain() -> (u64, u64) {
    boundary();
    black_box((1, 2))
}
#[repr(C)]
pub struct Dex(pub [u64; 0x510 / 8]);
#[repr(C)]
pub struct Dexs(pub Vec<Dex>);
#[repr(C)]
pub struct Fees(pub [u64; 2]);
#[repr(C)]
pub struct Validators(pub [u64; 2]);
impl Dexs {
    #[inline(never)]
    pub fn dex(&self, i: usize) -> &Dex {
        boundary();
        self.0.get(i).unwrap()
    }
    #[inline(never)]
    pub fn dex_mut(&mut self, i: usize) -> &mut Dex {
        boundary();
        self.0.get_mut(i).unwrap()
    }
}
impl Dex {
    #[inline(never)]
    pub fn withdraw(&mut self, mut user: User, amount: u64, validators: &Validators, fees: &mut Fees) -> Result<u64, L1Err> {
        boundary();
        black_box(&mut user);
        black_box((&mut self.0, amount, validators as *const _ as usize, fees as *mut _ as usize));
        if black_box(false) { Err(L1Err::V2) } else { Ok(black_box(1)) }
    }
}
#[repr(C)]
pub struct Bridge {
    pub has_reserve: bool,
    pub reserve: u64,
    pub pad: [u64; 0x1b8 / 8],
    pub balance: u64,
}
impl Bridge {
    #[inline(never)]
    pub fn request(&mut self, user: &User, destination: &User, net: u64, nonce: u64) {
        boundary();
        black_box((self as *mut _ as usize, user, destination, net, nonce));
    }
}
