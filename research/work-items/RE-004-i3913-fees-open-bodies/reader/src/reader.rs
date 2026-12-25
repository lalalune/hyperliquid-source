//! The reader behind the `userFees` reply, #115 `0x297b000`.
use chrono::{NaiveDate, NaiveDateTime, NaiveTime, TimeDelta};
use l1::{FeeState, Link, Links, FeeTracker, QUOTE, Rates, Schedule, User};
use std::hint::black_box;

/// Powers of ten by repeated multiplication (table `0x7cab68`).
static POW10: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};
#[repr(C)]
pub struct TokenInfo {
    before: [u64; 9],
    sz_decimals: u8,
    wei_decimals: u8,
}
pub struct SpotMeta {
    tokens: Vec<TokenInfo>,
}
impl SpotMeta {
    #[inline]
    fn token(&self, token: u64) -> &TokenInfo {
        self.tokens.get(token as usize).unwrap()
    }
    #[inline]
    fn units(&self, token: u64, amount: u64) -> f64 {
        amount as f64 / POW10[usize::from(self.token(token).wei_decimals)]
    }
}
#[repr(C)]
pub struct Exchange {
    before: [u64; 12],
    now: NaiveDateTime,
    between: [u64; 7],
    spot: SpotMeta,
    gap: [u64; 593],
    fees: FeeTracker,
    more: [u8; 0x4c10 - 0x1348 - size_of::<FeeTracker>()],
    links: Links,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Exchange, now) == 0x60 && offset_of!(Exchange, spot) == 0xa8);
    assert!(offset_of!(Exchange, fees) == 0x1348 && offset_of!(FeeTracker, users) == 0xb0 && offset_of!(FeeTracker, staking) == 0x30);
    assert!(offset_of!(Exchange, links) == 0x4c10);
    assert!(offset_of!(l1::UserRow, credits) == 0xa0 && offset_of!(l1::UserRow, since) == 0xc0);
    assert!(size_of::<l1::FeeState>() == 0x78 && size_of::<Schedule>() == 0x70 && size_of::<UserFees>() == 0x120);
    assert!(offset_of!(UserFees, trial) == 0 && offset_of!(UserFees, next_trial) == 0x30 && offset_of!(UserFees, daily) == 0x40);
    assert!(offset_of!(UserFees, escrow) == 0xf0 && offset_of!(UserFees, staking) == 0xf8 && offset_of!(UserFees, link) == 0x108);
};
#[repr(C)]
pub struct DailyVlm {
    volumes: [f64; 3],
    date: NaiveDate,
}
#[repr(C)]
pub struct TrialReply {
    cross: f64,
    add: f64,
    spot_cross: f64,
    spot_add: f64,
    end: u64,
}
#[repr(C)]
pub struct StakingReply {
    bps: f64,
    discount: f64,
}
pub struct UserFees {
    daily: Vec<DailyVlm>,
    schedule: Schedule,
    cross: f64,
    add: f64,
    spot_cross: f64,
    spot_add: f64,
    referral: f64,
    trial: Option<TrialReply>,
    escrow: f64,
    next_trial: Option<u64>,
    link: Option<Link>,
    staking: StakingReply,
}
#[inline]
fn millis(day: NaiveDate) -> u64 {
    day.and_time(NaiveTime::MIN).and_utc().timestamp_millis().max(0) as u64
}
#[cfg(n2)]
#[inline]
fn next_trial(row: &l1::UserRow) -> Option<NaiveDate> {
    row.since.map(|day| day + TimeDelta::days(90))
}
impl Exchange {
    #[cfg(e3)]
    #[inline]
    fn escrow(&self, row: Option<&l1::UserRow>) -> f64 {
        row.and_then(|r| r.credits.get(&QUOTE)).map_or(0.0, |c| self.spot.units(QUOTE, c.escrow))
    }
    /// Place holder for the daily row (`0x2c81080`). Only its call is compared. It is large, so that the closure around it stays a function.
    #[inline(always)]
    fn daily_vlm(&self, today: &NaiveDate, user: &User, ago: u32) -> DailyVlm {
        let date = *today - TimeDelta::days(ago.into());
        let mut volumes = [0.0; 3];
        for (i, volume) in volumes.iter_mut().enumerate() {
            *volume = black_box(self.fees.users.get(user).map_or(0.0, |row| row.volume(black_box(i), date)));
        }
        DailyVlm { volumes, date }
    }
    #[inline]
    fn link(&self, user: User) -> Option<&Link> {
        self.links.get(&user)
    }
}
/// Two direct callers in this unit, a build device: `user_fees` is then local to its unit, as in the node.
#[cfg(c2)]
pub fn cached(user: &User, exchange: &Exchange, fresh: bool) -> Box<(UserFees, bool)> {
    if fresh { let fees = user_fees(user, exchange); black_box(&fees.escrow); Box::new((fees, true)) } else { Box::new((user_fees(user, exchange), false)) }
}
#[cfg_attr(any(c1, c2), inline(never))]
pub fn user_fees(user: &User, exchange: &Exchange) -> UserFees {
    let user = *user;
    let today = exchange.now.date();
    let row = |ago| {
        let today = &today;
        exchange.daily_vlm(today, &user, ago)
    };
    #[cfg(not(any(w1, w2)))]
    let daily = (0..=14).rev().map(row).collect();
    #[cfg(w1)]
    let daily = (0..=14).map(row).rev().collect();
    #[cfg(w2)]
    let daily = (0..=14).rev().map(row).collect::<Vec<_>>();
    let row = exchange.fees.users.get(&user);
    #[cfg(d1)]
    let FeeState { rates: Rates { cross, add, spot_cross, spot_add }, staked, trial, .. } = exchange.fees.user_fee_state(user);
    #[cfg(d2)]
    let FeeState { rates: Rates { cross, add, spot_cross, spot_add }, trial, staked, .. } = exchange.fees.user_fee_state(user);
    #[cfg(not(q1))]
    let schedule = exchange.fees.schedule();
    #[cfg(not(any(l1, l2, l3, l4, q1)))]
    let link = exchange.link(user).copied();
    #[cfg(l3)]
    let link = exchange.link(user).map(|link| Link { kind: link.kind, user: link.user });
    #[cfg(l4)]
    let link = match exchange.link(user) { Some(&Link { kind, user }) => Some(Link { kind, user }), None => None };
    #[cfg(any(l1, l2))]
    let link = exchange.link(user);
    #[cfg(l1)]
    let link = link.copied();
    #[cfg(e2)]
    let escrow = row.and_then(|r| r.credits.get(&QUOTE)).map_or(0.0, |c| exchange.spot.units(QUOTE, c.escrow));
    #[cfg(n3)]
    let next_trial = row.and_then(|r| r.since).map(|day| millis(day + TimeDelta::days(90)));
    UserFees {
        #[cfg(q1)]
        schedule: exchange.fees.schedule(),
        #[cfg(l2)]
        link: link.copied(),
        #[cfg(q1)]
        link: exchange.link(user).copied(),
        daily,
        #[cfg(not(q1))]
        schedule,
        cross,
        add,
        spot_cross,
        spot_add,
        referral: exchange.fees.referral_discount(user),
        #[cfg(not(any(p1, p2)))]
        trial: trial.map(|t| TrialReply {
            cross: t.rates.cross,
            add: t.rates.add,
            spot_cross: t.rates.spot_cross,
            spot_add: t.rates.spot_add,
            end: millis(t.end),
        }),
        #[cfg(p1)]
        trial: match trial {
            Some(t) => Some(TrialReply { cross: t.rates.cross, add: t.rates.add, spot_cross: t.rates.spot_cross, spot_add: t.rates.spot_add, end: millis(t.end) }),
            None => None,
        },
        #[cfg(p2)]
        trial: trial.map(|t| { let Rates { cross, add, spot_cross, spot_add } = t.rates; let end = millis(t.end); TrialReply { cross, add, spot_cross, spot_add, end } }),
        #[cfg(not(any(e1, e2, e3)))]
        escrow: row.and_then(|r| r.credits.get(&QUOTE)).map_or(0.0, |c| exchange.spot.units(QUOTE, c.escrow)),
        #[cfg(e1)]
        escrow: match row.and_then(|r| r.credits.get(&QUOTE)) { Some(c) => exchange.spot.units(QUOTE, c.escrow), None => 0.0 },
        #[cfg(e2)]
        escrow,
        #[cfg(e3)]
        escrow: exchange.escrow(row),
        #[cfg(not(any(n1, n2, n3, n4)))]
        next_trial: row.and_then(|r| r.since).map(|day| millis(day + TimeDelta::days(90))),
        #[cfg(n1)]
        next_trial: match row.and_then(|r| r.since) { Some(day) => Some(millis(day + TimeDelta::days(90))), None => None },
        #[cfg(n2)]
        next_trial: row.and_then(next_trial).map(millis),
        #[cfg(n3)]
        next_trial,
        #[cfg(n4)]
        next_trial: row.and_then(|r| r.since.map(|day| millis(day + TimeDelta::days(90)))),
        #[cfg(not(any(l2, q1)))]
        link,
        staking: StakingReply { bps: staked, discount: exchange.fees.staking_discount(staked) },
    }
}
/// Direct callers, build devices: `user_fees` is then local to its unit, as in the node. Not reconstructed functions.
#[cfg(c1)]
pub mod callers {
    use super::*;
    pub fn whole(user: &User, exchange: &Exchange) -> Box<UserFees> {
        Box::new(user_fees(user, exchange))
    }
    pub fn referral(user: &User, exchange: &Exchange) -> f64 {
        user_fees(user, exchange).referral
    }
}
