//! Fee tracker as the `userFees` reader sees it. Names follow the reader of the reply and are inferences.
#![forbid(unsafe_code)]
use chrono::NaiveDate;
use indexmap::IndexMap;
use node115_base::l1_map::L1Map;
use std::hash::{Hash, Hasher};
use std::hint::black_box;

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
#[cfg_attr(any(z11, z12), derive(Clone, Copy))]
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
const _: () = assert!(std::mem::offset_of!(VipTier, rates) == 0 && std::mem::offset_of!(VipTier, cutoff) == 0x20 && size_of::<VipTier>() == 0x30);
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
    after: [u64; 10],
}
impl FeeTracker {
    /// `0x3c18260`
    #[inline(never)]
    pub fn user_fee_state(&self, user: User) -> FeeState {
        black_box((self, user));
        if black_box(false) { panic!() }
        black_box(FeeState { rates: ZERO, staked: 0.0, trial: None, scale: 1.0 })
    }
    /// `0x3c17390`
    #[inline(never)]
    pub fn referral_discount(&self, user: User) -> f64 {
        black_box((self, user));
        if black_box(false) { panic!() }
        black_box(0.0)
    }
    #[inline]
    pub fn staking_discount(&self, staked: f64) -> f64 {
        self.staking.iter().take_while(|t| !(t.bps > staked)).fold(0.0, |_, t| t.discount)
    }
}
#[cfg(s1)]
#[derive(Clone, Copy)]
pub enum Kind { Staking, Requested, Trading }
#[cfg(s1)]
#[derive(Clone, Copy)]
pub struct Link { pub kind: Kind, pub user: User }
#[cfg(not(s1))]
#[derive(Clone, Copy)]
pub enum Link {
    Staking(User),
    Requested(User),
    Trading(User),
}
/// The link of a user to another account.
#[repr(transparent)]
pub struct Links(L1Map<User, Link>);
impl Links {
    #[cfg_attr(not(i1), inline)]
    pub fn get(&self, user: &User) -> Option<&Link> {
        self.0.get(user)
    }
}
/// Other users of that map, build devices: they keep its tree search a function of its own (`0x35bdc20`).
pub mod other {
    use super::{Link, Links, User};
    #[cfg(o1)]
    pub fn insert(links: &mut Links, user: User, link: Link) {
        links.0.insert(user, link);
    }
    #[cfg(o2)]
    pub fn remove(links: &mut Links, user: &User) -> bool {
        links.0.remove(user).is_some()
    }
    #[cfg(o3)]
    pub fn has(rows: &std::collections::BTreeMap<User, Link>, user: &User) -> bool {
        rows.contains_key(user)
    }
    pub fn keep() {
        #[cfg(o1)]
        std::hint::black_box(insert as fn(&mut _, _, _));
        #[cfg(o2)]
        std::hint::black_box(remove as fn(&mut _, &_) -> _);
        #[cfg(o3)]
        std::hint::black_box(has as fn(&_, &_) -> _);
    }
}
#[cfg(r1)]
extern crate self as l1;
#[cfg(r1)]
#[path = "../../src/reader.rs"]
pub mod reader;
pub mod schedule;
pub use schedule::Schedule;
const ZERO: Rates = Rates { cross: 0.0, add: 0.0, spot_cross: 0.0, spot_add: 0.0 };
