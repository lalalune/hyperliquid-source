//! Parts that the node keeps in another crate: the shared default account and the period counter.
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Class { C0, C1, C2, C3, C4 }
#[repr(C)]
pub struct Account { pub head: [u64; 7], pub word: u32, pub class: Class }
pub static DEFAULT: LazyLock<Account> = LazyLock::new(|| Account { head: [black_box(0); 7], word: 0, class: Class::C0 });

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub [u32; 3]);
#[repr(C)]
pub struct PeriodCounter { pub count: u64, pub last: Time }
impl PeriodCounter {
    /// 0x420bdc0
    #[inline(never)]
    pub fn record(&mut self, now: &Time, period: NonZeroU64, limit: u64) -> bool {
        if black_box(false) { panic!() }
        black_box((&mut *self, now, period, limit));
        black_box(true)
    }
}

/// Refusals of an outcome action: 37 values, so that `Result<(), Status>` has 0x25 for `Ok`.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Status { S0, S1, S2, S3, S4, S5, S6, S7, S8, S9, S10, S11, S12, S13, S14, S15, S16, S17, S18, S19, S20, S21, S22, S23, S24, S25, S26, S27, S28, S29, S30, S31, S32, S33, S34, S35, S36 }
/// Checked request (24 bytes) and plan of an outcome split (0xe0 bytes, three kinds in the first word).
#[derive(Clone, Copy)]
pub struct Request(pub [u64; 3]);
#[repr(u64)]
#[derive(Clone, Copy)]
pub enum Side { A, B, C }
#[repr(C)]
pub struct Plan { pub side: Side, pub words: [u64; 27] }
#[repr(C)]
pub struct OutcomeLimits(pub [u64; 11]);
/// Outcome registry, at +0xd8 of the state. A cell: the node reloads the depth counter after `request` failed.
#[repr(C)]
pub struct Outcomes(pub [std::cell::Cell<u64>; 4]);
impl Outcomes {
    /// 0x3c00da0, only the signature is modelled.
    #[inline(never)]
    pub fn request(&self, user: User, id: u64, amount: u64, limits: &OutcomeLimits) -> Result<Request, Status> { if black_box(false) { panic!() } black_box((self, &user, id, amount, limits)); black_box(Err(Status::S1)) }
    /// 0x3c025e0, only the signature is modelled.
    #[inline(never)]
    pub fn split_plan(&self, request: Request) -> Result<Option<Plan>, Status> { if black_box(false) { panic!() } black_box((self, &request)); black_box(Err(Status::S1)) }
}
