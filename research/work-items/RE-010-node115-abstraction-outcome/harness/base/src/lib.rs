//! Error envelope, account key and the list of perp DEX states: they live outside the crate of the wrapper.
#![allow(dead_code)]
use std::hint::black_box;
mod err;
pub use err::L1Err;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct User(pub [u8; 20]);
/// One write of the 20 bytes without a length, as the address types of the Ethereum crates do.
impl std::hash::Hash for User { fn hash<H: std::hash::Hasher>(&self, state: &mut H) { state.write(&self.0) } }
impl std::fmt::Debug for L1Err {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("e") }
}
/// State of one perp DEX (0x510 bytes); the word at +0x58 is its collateral token.
#[repr(C)] pub struct Dex { pub a: [u64; 12], pub z: [u64; (0x510 - 0x60) / 8] }
/// `l1/src/dex_registry/clearinghouses.rs`
pub struct Dexs(pub Vec<Dex>);
impl Dexs {
    pub fn get(&self, dex: usize) -> &Dex { self.0.get(dex).ok_or(L1Err::NoDex).unwrap() }
    /// The same lookup, called through a slot (0x446b370).
    #[inline(never)]
    pub fn at(&self, dex: usize) -> &Dex { if std::hint::black_box(false) { panic!() } &std::hint::black_box(self).0[dex] }
}

/// Refusals of an outcome action: 37 values, so that `Result<(), Status>` has 0x25 for `Ok`.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Status { S0, S1, S2, S3, S4, S5, S6, S7, S8, S9, S10, S11, S12, S13, S14, S15, S16, S17, S18, S19, S20, S21, S22, S23, S24, S25, S26, S27, S28, S29, S30, S31, S32, S33, S34, S35, S36 }
/// A refusal becomes the error of the action through `?`.
impl From<Status> for L1Err { #[inline] fn from(status: Status) -> Self { L1Err::Outcome(status) } }
/// Checked request (24 bytes) and plan of an outcome split (0xe0 bytes, three kinds in the first word).
#[derive(Clone, Copy)]
pub struct Request(pub [u64; 3]);
#[repr(u64)]
#[derive(Clone, Copy)]
pub enum Side { A, B, C }
#[repr(C)]
pub struct Plan { pub side: Side, pub words: [u64; 27] }
#[repr(C)]
pub struct Limits(pub [u64; 11]);
/// Outcome registry, at +0xd8 of the state. A cell: the node reloads the depth counter after `request` failed.
#[repr(C)]
pub struct Outcomes(pub [std::cell::Cell<u64>; 4]);
impl Outcomes {
    /// 0x3c00da0, only the signature is modelled.
    #[inline(never)]
    pub fn request(&self, user: User, id: u64, amount: u64, limits: &Limits) -> Result<Request, Status> { if black_box(false) { panic!() } black_box((self, &user, id, amount, limits)); black_box(Err(Status::S1)) }
    /// 0x3c025e0, only the signature is modelled.
    #[inline(never)]
    pub fn split_plan(&self, request: Request) -> Result<Option<Plan>, Status> { if black_box(false) { panic!() } black_box((self, &request)); black_box(Err(Status::S1)) }
}
