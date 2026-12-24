//! Referral codes in node #115: registration 0x3c193d0 and referral 0x3c17590.
//! Names are inferred.
#![forbid(unsafe_code)]
pub mod l1_map;
pub mod referral_total;
pub mod register;
#[cfg(test)]
mod tests;

use chrono::NaiveDateTime;
use indexmap::{IndexMap, map::Entry};
use l1_map::L1Map;
use std::collections::BTreeMap;
use std::error::Error;
use std::hash::{Hash, Hasher};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

pub type Users = IndexMap<Address, UserFees>;

/// Only `referrer` is used here. The other fields fix its place and the row size.
#[derive(Default)]
#[repr(C)]
pub struct UserFees {
    pub volume: referral_total::VolumeUser,
    pad: u32,
    pub referrer: Option<Address>,
}

/// One referrer: its code, the users it brought in, and how many more it may bring in
/// during the current period.
pub struct Referrer {
    pub code: String,
    pub left: u64,
    pub users: L1Map<Address, NaiveDateTime>,
    pub period: u64,
    pub quota: u64,
}

#[repr(C)]
pub struct FeeTracker {
    before: [u64; 22],
    pub users: Users,
    pub referrers: L1Map<Address, Referrer>,
    pub codes: L1Map<String, Address>,
    between: [u64; 7],
    pub period_millis: u64,
}

/// The unused variants fix the tag range, size and alignment, so that success is 0x1a2,
/// and make the drop code too large to inline.
#[repr(u16)]
pub enum Failure {
    First(String) = 0,
    Text(Vec<String>) = 0x3d,
    Source(Box<dyn Error>) = 0x40,
    Names(String, String) = 0x50,
    Rows(Vec<Vec<u8>>) = 0x60,
    Table(BTreeMap<u64, String>) = 0x70,
    SelfReferral = 0xa2,
    AlreadySet = 0xa3,
    Length = 0xa4,
    Taken = 0xa7,
    Registered = 0xa8,
    Volume = 0xa9,
    Quota = 0xa5,
    UnknownCode = 0xa6,
    Last(u128, [u64; 10]) = 0x1a1,
}

#[inline(never)]
fn or_default(entry: Entry<'_, Address, UserFees>) -> &mut UserFees {
    entry.or_default()
}

impl Referrer {
    /// Uses one place of the current period. A different period, also an earlier one,
    /// starts again with the full quota, which is at least 1000.
    fn take(&mut self, time: &NaiveDateTime, period_millis: u64) -> Result<(), Failure> {
        let millis = time.and_utc().timestamp_millis().max(0) as u64;
        let period = millis
            .checked_div(period_millis)
            .ok_or_else(|| Failure::Quota)?;
        if period != self.period {
            self.period = period;
            self.left = self.quota.max(1000);
        }
        // The target builds and drops this error on success too.
        self.left = self.left.checked_sub(1).ok_or(Failure::Quota)?;
        Ok(())
    }
}

/// Record the owner of `code` as the user's referrer, once.
/// The user row is created before the remaining checks. An owner without a record gives
/// success without a referrer.
pub fn set_referrer(
    tracker: &mut FeeTracker,
    user: &Address,
    code: &str,
    time: &NaiveDateTime,
) -> Result<(), Failure> {
    let referrer = *tracker
        .codes
        .get(code)
        .ok_or_else(|| Failure::UnknownCode)?;
    if *user == referrer {
        return Err(Failure::SelfReferral);
    }
    let row = or_default(tracker.users.entry(*user));
    if row.referrer.is_some() {
        return Err(Failure::AlreadySet);
    }
    let Some(state) = tracker.referrers.get_mut(&referrer) else {
        return Ok(());
    };
    state.take(time, tracker.period_millis)?;
    state.users.insert(*user, *time);
    row.referrer = Some(referrer);
    Ok(())
}

/// Second users of the maps and the error. They keep the shared helpers out of line.
pub fn entry_of(users: &mut Users, user: Address) -> Entry<'_, Address, UserFees> {
    users.entry(user)
}

pub fn remove_user(users: &mut Users, user: &Address) -> bool {
    users.swap_remove(user).is_some()
}

pub fn discard(failure: Failure) {
    drop(failure)
}

pub fn forget(map: &mut L1Map<Address, NaiveDateTime>, user: &Address) -> Option<NaiveDateTime> {
    map.remove(user)
}

pub fn owner(codes: &L1Map<String, Address>, code: &str) -> Option<Address> {
    codes.get(code).copied()
}

pub fn record<'a>(
    map: &'a mut L1Map<Address, Referrer>,
    owner: &Address,
) -> Option<&'a mut Referrer> {
    map.get_mut(owner)
}
