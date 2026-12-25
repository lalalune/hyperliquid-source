// SPDX-License-Identifier: MIT
//! Layout projections of the #115 types read by the match step, and opaque stand-ins for its callees.
use std::hint::black_box;
use std::sync::LazyLock;
pub type User = [u8; 20];
#[derive(Clone)]
pub struct Linked { pub w18: u64, pub user: User, pub legs: Vec<[u64; 4]> }
#[derive(Clone)]
pub enum Group { None, Peer(u64), Other(u64) }
#[derive(Clone)]
#[repr(C)] pub struct Links { pub parent: Option<u64>, pub group: Group, pub children: Vec<u64> }
#[repr(C)]
pub struct Terms {
    pub w00: Option<u64>, pub links: Links, pub w48: Option<u64>, pub linked: Option<Linked>,
    pub limit_px: i64, pub b98: u64, pub reduce_only: bool, pub cloid: Option<[u8; 16]>, pub side: bool,
}
#[repr(C)]
pub struct Resting { pub head: [u64; 4], pub terms: Terms, pub wd8: u64, pub sz: u64, pub we8: [u64; 2], pub user: User }
#[repr(C)]
pub struct Taker {
    pub w00: Option<u64>, pub builder: Option<Linked>, pub w48: u64, pub px: u64, pub w58: u64,
    pub user: User, pub side: bool, pub cloid: Option<[u8; 16]>,
}
#[derive(Debug)]
#[repr(u16)]
pub enum L1Err { E0 = 0, WrongMarket = 0x67, Gate { asset: u32, why: Why } = 0xc8, TooMany = 0xdf, UserTooMany = 0xe0, NoDex = 0x156, Text(String) = 0x150, Rows(Vec<String>) = 0x151, Pair(Vec<Vec<String>>) = 0x152, Opt(Option<String>) = 0x153, Many(Vec<Vec<u8>>) = 0x1a1 }
#[derive(Debug)]
pub enum Why { Text(String, u64), W0, W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12, W13, W14, W15, W16, W17, W18, W19, W20, W21, W22, W23, W24, W25, W26 }
#[derive(Clone, Copy)]
pub struct Clock(pub i32, pub u32, pub u32);
#[repr(C)] pub struct Dex(pub [u64; 162]);
#[repr(C)] pub struct Fees(pub [u64; 50]);
#[repr(C)]
pub struct Exch<const N: usize> {
    pub head: [u64; 12], pub clock: Clock, pub w6c: u32, pub w70: [u64; N], pub dexes: Vec<Dex>, pub fees: Fees,
    pub w968: [u8; 0x232], pub flag: u8,
}
#[repr(C)]
pub struct Kind(pub [u64; 5]);
#[repr(C, u32)]
pub enum Leg { Cross { a: [u64; 4], v: Option<Vec<[u8; 32]>>, b: [u64; 9] }, Iso { a: [u64; 4], v: Option<Vec<[u8; 32]>>, b: [u64; 9] } }
#[repr(C)]
pub struct Body { pub kind: Kind, pub leg: Option<Leg>, pub hashes: Option<Vec<[u8; 32]>>, pub rest: [u64; 10] }
/// The maker and taker records: a two-variant enum whose tag rustc widens to 8 bytes, so Option<Rec> uses it (None = 2).
pub enum Fill { Maker(Body), Taker(Body) }
#[repr(C)]
pub struct Rec { pub fills: [Fill; 2], pub px: u64, pub asset: u64, pub sz: u64, pub ntl: u64, pub w260: u64, pub clock: Clock, pub side: bool }
#[derive(Clone, Copy)]
pub enum Reason { Margin, ReduceOnly, SelfTrade }
pub struct Out { pub err: Result<(), Why>, pub limit: u64, pub fill: Option<Rec>, pub cancel: Option<Reason> }
#[repr(C)]
pub struct FeeReq { pub builder: Option<core::ptr::NonNull<Linked>>, pub asset: u64, pub fees: *const Fees, pub user: User, pub mode: u8, pub taker: bool, pub side: bool }
pub struct Checks(pub bool, pub bool);
// Stand-ins for the GOT callees (bodies not modelled). They may unwind, as the #115 calls have landing pads.
#[inline(never)]
pub fn is_vault(u: &User) -> bool { black_box(u); opaque() }
#[inline(never)]
pub fn position(dex: &Dex, mut user: User, asset: u64) -> i64 { black_box((dex, &mut user, asset)); opaque() }
#[inline(never)]
pub fn fee_rate(dex: &Dex, req: &FeeReq) -> f64 { black_box((dex, req)); opaque() }
#[inline(never)]
pub fn max_sz(dex: &Dex, asset: u64, user: &User, side: bool, px: u64, cb: fn(&Dex) -> u64, z: u64, fee: f64) -> (u64, u64) { black_box((dex, asset, user, side, px, cb, z, fee)); opaque() }
#[inline(never)]
pub fn netting(dex: &Dex, rec: &Rec) -> Checks { black_box((dex, rec)); opaque() }
pub fn cb(d: &Dex) -> u64 { black_box(d.0[0]) }
#[inline(always)]
pub fn opaque<T>() -> T {
    if black_box(false) { panic!() }
    unsafe { core::ptr::read(black_box(core::ptr::NonNull::<T>::dangling().as_ptr())) }
}
