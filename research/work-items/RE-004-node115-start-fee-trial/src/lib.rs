//! `start_fee_trial` of Linux x86-64 node #115, 0x3c18390..0x3c18a7e.
#![forbid(unsafe_code)]
use chrono::{NaiveDate, TimeDelta};
use indexmap::{map::Entry, IndexMap};
use offer::offer;
use std::hash::{Hash, Hasher};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

pub type Users = IndexMap<Address, UserFees>;

#[derive(Clone, Debug, PartialEq)]
pub struct Rates {
    pub cross: f64,
    pub add: f64,
    pub spot_cross: f64,
    pub spot_add: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Trial {
    pub requested: Rates,
    pub replaced: Rates,
    pub end: NaiveDate,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FeeState {
    pub rates: Rates,
    pub stake: f64,
    pub trial: Option<Trial>,
    pub factor: f64,
}

#[derive(Default)]
#[repr(C)]
pub struct UserFees {
    pub state: Option<FeeState>,
    middle: [u64; 8],
    pub last_trial_end: Option<NaiveDate>,
    after: [u32; 7],
}

#[repr(C)]
pub struct VipTier {
    pub rates: Rates,
    after: [u64; 2],
}

#[repr(C)]
pub struct FeeTracker {
    pub vip: Vec<VipTier>,
    /// Maker tiers: threshold and add rate.
    pub maker: Vec<(f64, f64)>,
    /// Stake tiers: threshold and discount.
    pub stake: Vec<(f64, f64)>,
    before: [u64; 4],
    pub base: Rates,
    middle: [u64; 5],
    pub users: Users,
    after: [u64; 18],
    pub trials_disabled: bool,
}

#[repr(C)]
pub struct Linked {
    before: [u64; 3],
    pub user: Address,
    after: [u32; 5],
}

/// The four decimal strings in their order in the request.
pub struct Request {
    pub text: [String; 4],
}

/// The error is 112 bytes and 16-byte aligned; success uses the tag after the last one.
#[derive(Debug)]
#[repr(u16)]
pub enum Failure {
    First = 0,
    Number = 0xaf,
    AlreadyStarted = 0x149,
    RateNotFound = 0x14a,
    RatesAlreadyMet = 0x14b,
    EndedTooRecently = 0x14c,
    Disabled = 0x14d,
    TooLong(String) = 0x158,
    Last(u128, [u64; 10]) = 0x1a1,
}

/// Stands in for the converter 0x36a5540: its string order and length limit, not its number parser.
#[inline(never)]
fn parse(request: &Request) -> Result<Rates, Failure> {
    let rate = |text: &String| {
        if text.len() > 100 {
            return Err(Failure::TooLong(text.clone()));
        }
        text.parse().map_err(|_| Failure::Number)
    };
    let [a, b, c, d] = &request.text;
    Ok(Rates { cross: rate(b)?, add: rate(a)?, spot_cross: rate(d)?, spot_add: rate(c)? })
}

#[inline(never)]
fn get<'a>(users: &'a Users, user: &Address) -> Option<&'a UserFees> {
    users.get(user)
}

#[inline(never)]
fn entry(users: &mut Users, user: Address) -> Entry<'_, Address, UserFees> {
    users.entry(user)
}

#[inline(never)]
fn or_default(entry: Entry<'_, Address, UserFees>) -> &mut UserFees {
    entry.or_default()
}

/// A second user of the map's hash and find, which keeps them out of line.
pub fn remove(users: &mut Users, user: &Address) -> bool {
    users.swap_remove(user).is_some()
}

pub mod days {
    use super::*;

    #[inline(never)]
    pub fn later(date: NaiveDate, days: u32) -> NaiveDate {
        date + TimeDelta::days(days.into())
    }
}

#[inline(always)]
fn each(a: &Rates, f: impl Fn(f64) -> f64) -> Rates {
    Rates { cross: f(a.cross), add: f(a.add), spot_cross: f(a.spot_cross), spot_add: f(a.spot_add) }
}

#[inline(always)]
fn both(a: &Rates, b: &Rates, f: impl Fn(f64, f64) -> f64) -> Rates {
    Rates {
        cross: f(a.cross, b.cross),
        add: f(a.add, b.add),
        spot_cross: f(a.spot_cross, b.spot_cross),
        spot_add: f(a.spot_add, b.spot_add),
    }
}

impl FeeTracker {
    #[inline(always)]
    fn state(&self, user: Address) -> FeeState {
        if user == Address([0xff; 20]) || user == Address([0xfe; 20]) {
            let rates = Rates { cross: 0.0, add: 0.0, spot_cross: 0.0, spot_add: 0.0 };
            return FeeState { rates, stake: 0.0, trial: None, factor: 0.0 };
        }
        if let Some(UserFees { state: Some(state), .. }) = get(&self.users, &user) {
            let rates = each(&state.rates, |rate| rate);
            return FeeState { rates, stake: state.stake, trial: state.trial.clone(), factor: state.factor };
        }
        FeeState { rates: each(&self.base, |rate| rate), stake: 0.0, trial: None, factor: 1.0 }
    }

    /// The rates of one VIP tier, or the cross rates of one with the add rate of a maker tier.
    #[inline(always)]
    fn offers(&self, rates: &Rates) -> bool {
        let mut cross = false;
        for tier in &self.vip {
            let tier = &tier.rates;
            if tier.cross == rates.cross && tier.spot_cross == rates.spot_cross {
                cross = true;
                if tier.add == rates.add && tier.spot_add == rates.spot_add {
                    return true;
                }
            }
        }
        if !cross {
            return false;
        }
        for tier in &self.maker {
            if tier.1 == rates.add && tier.1 == rates.spot_add {
                return true;
            }
        }
        false
    }

    #[inline(always)]
    fn discount(&self, stake: f64) -> f64 {
        let mut discount = 0.0;
        for tier in &self.stake {
            if tier.0 > stake {
                break;
            }
            discount = tier.1;
        }
        discount
    }
}

/// A module of its own is a compilation unit of its own, so this is inlined by ThinLTO only.
pub mod offer {
    use super::*;

    pub fn offer(tracker: &FeeTracker, current: &FeeState, requested: Rates, end: NaiveDate) -> FeeState {
        let discount = tracker.discount(current.stake);
        let adjusted = each(&requested, |rate| if rate > 0.0 { rate * (1.0 - discount) } else { rate });
        let gain = both(&current.rates, &adjusted, |a, b| (a - b).max(0.0));
        let better = (gain.cross != 0.0) | (gain.add != 0.0) | (gain.spot_cross != 0.0) | (gain.spot_add != 0.0);
        let trial = if better { Some(Trial { requested, replaced: current.rates.clone(), end }) } else { None };
        FeeState {
            rates: both(&adjusted, &current.rates, f64::min),
            stake: current.stake,
            trial,
            factor: current.factor,
        }
    }
}

pub fn start_fee_trial(
    tracker: &mut FeeTracker,
    user: &Address,
    today: &NaiveDate,
    request: &Request,
    linked: Option<&Vec<Linked>>,
) -> Result<(), Failure> {
    let current = tracker.state(*user);
    if tracker.trials_disabled {
        return Err(Failure::Disabled);
    }
    if current.trial.is_some() {
        return Err(Failure::AlreadyStarted);
    }
    let requested = parse(request)?;
    if !tracker.offers(&requested) {
        return Err(Failure::RateNotFound);
    }
    let today = *today;
    if let Some(end) = get(&tracker.users, user).and_then(|fees| fees.last_trial_end) {
        if days::later(end, 90) > today {
            return Err(Failure::EndedTooRecently);
        }
    }
    let end = today + TimeDelta::days(14);
    let state = offer(tracker, &current, requested, end);
    if state.trial.is_none() {
        return Err(Failure::RatesAlreadyMet);
    }
    if let Some(linked) = linked {
        for other in linked {
            or_default(tracker.users.entry(other.user)).state = Some(state.clone());
        }
    }
    or_default(entry(&mut tracker.users, *user)).state = Some(state);
    Ok(())
}

#[cfg(test)]
mod tests;
