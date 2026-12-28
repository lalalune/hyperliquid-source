//! Fee tracker as the `userFees` reader sees it. Names follow the reader of the reply and are inferences.
#![forbid(unsafe_code)]
use chrono::NaiveDate;
use indexmap::IndexMap;
mod l1_map;
pub use l1_map::L1Map;
use std::hash::{Hash, Hasher};
use std::hint::black_box;
#[cfg(not(fixtures))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
impl Hash for User {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}
pub type Token = u64;
pub const QUOTE: Token = 0;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Rates {
    pub cross: f64,
    pub add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Trial {
    pub rates: Rates,
    pub without: Rates,
    pub end: NaiveDate,
}
/// What the tracker keeps for a user between two daily changes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FeeState {
    pub rates: Rates,
    pub staked: f64,
    pub trial: Option<Trial>,
    pub scale: f64,
}
/// Credits of one user in one token.
#[derive(Default)]
#[repr(C)]
pub struct Credits {
    pub volume: [u64; 2],
    reserved: u64,
    pub paid: [u64; 2],
    pub escrow: u64,
}
/// Fee record of one user.
#[repr(C)]
#[derive(Default)]
pub struct UserRow {
    rates: [u64; 16],
    volumes: L1Map<u64, u64>,
    pub credits: L1Map<Token, Credits>,
    pub since: Option<NaiveDate>,
    referrer: Option<User>,
}
impl UserRow {
    #[inline(always)]
    pub fn volume(&self, lane: usize, day: NaiveDate) -> f64 {
        black_box((self.rates[lane], day)).0 as f64
    }
}
#[repr(C)]
pub struct StakingTier {
    pub bps: f64,
    pub discount: f64,
}
pub struct VipTier {
    pub rates: Rates,
    pub cutoff: u64,
    pub scale: f64,
}
pub struct MmTier {
    pub fraction: f64,
    pub add: f64,
}
const _: () = assert!(
    std::mem::offset_of!(VipTier, rates) == 0
        && std::mem::offset_of!(VipTier, cutoff) == 0x20
        && size_of::<VipTier>() == 0x30
);
#[repr(C)]
pub struct FeeTracker {
    pub vip: Vec<VipTier>,
    pub mm: Vec<MmTier>,
    pub staking: Vec<StakingTier>,
    before: [u64; 4],
    pub base: Rates,
    pub referral: f64,
    between: [u64; 4],
    pub users: IndexMap<User, UserRow>,
    // Harness callbacks stand in for out-of-window queries.
    pub state_for: fn(User) -> FeeState,
    pub referral_for: fn(User) -> f64,
    after: [u64; 8],
}
impl FeeTracker {
    #[cfg(fixtures)]
    pub fn fixture(state_for: fn(User) -> FeeState, referral_for: fn(User) -> f64) -> Self {
        Self {
            vip: vec![],
            mm: vec![],
            staking: vec![],
            before: [0; 4],
            base: ZERO,
            referral: 0.0,
            between: [0; 4],
            users: IndexMap::new(),
            state_for,
            referral_for,
            after: [0; 8],
        }
    }
    /// `0x3c18260`
    #[inline(never)]
    pub fn user_fee_state(&self, user: User) -> FeeState {
        (self.state_for)(user)
    }
    /// `0x3c17390`
    #[inline(never)]
    pub fn referral_discount(&self, user: User) -> f64 {
        (self.referral_for)(user)
    }
    #[inline]
    pub fn staking_discount(&self, staked: f64) -> f64 {
        self.staking
            .iter()
            .take_while(|t| !(t.bps > staked))
            .fold(0.0, |_, t| t.discount)
    }
}
#[derive(Clone, Copy)]
pub enum Link {
    Staking(User),
    Requested(User),
    Trading(User),
}
/// The link of a user to another account.
#[repr(transparent)]
#[derive(Default)]
pub struct Links(pub L1Map<User, Link>);
impl Links {
    pub fn get(&self, user: &User) -> Option<&Link> {
        self.0.get(user)
    }
}
pub mod schedule;
pub use schedule::Schedule;
pub const ZERO: Rates = Rates {
    cross: 0.0,
    add: 0.0,
    spot_cross: 0.0,
    spot_add: 0.0,
};

/// Keep the signed date addition across the crate boundary for ThinLTO.
pub fn advance_days(day: NaiveDate, n: i64) -> NaiveDate {
    day + chrono::TimeDelta::days(n)
}
