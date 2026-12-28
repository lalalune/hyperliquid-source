use super::*;
use l1::{Credits, L1Map, StakingTier, Trial, UserRow, ZERO};

const USER: User = User([7; 20]);
const OTHER: User = User([42; 20]);

fn day(year: i32, month: u32, date: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(year, month, date).unwrap()
}

fn state(user: User) -> FeeState {
    assert_eq!(user, USER);
    FeeState {
        rates: Rates {
            cross: 1.,
            add: 2.,
            spot_cross: 3.,
            spot_add: 4.,
        },
        staked: 20.,
        trial: None,
        scale: 1.,
    }
}

fn exchange() -> Exchange {
    Exchange {
        before: [0; 12],
        now: day(2024, 3, 5).and_hms_opt(23, 59, 59).unwrap(),
        between: [0; 7],
        spot: SpotMeta { tokens: vec![] },
        gap: [0; 593],
        fees: FeeTracker::fixture(state, |u| {
            assert_eq!(u, USER);
            0.0625
        }),
        more: [0; 0x4c10 - 0x1348 - size_of::<FeeTracker>()],
        links: Links::default(),
    }
}

fn credit(escrow: u64) -> Credits {
    let mut c = Credits::default();
    c.escrow = escrow;
    c
}

fn quote(ex: &mut Exchange, decimals: u8) {
    ex.spot.tokens.push(TokenInfo {
        before: [0; 9],
        sz_decimals: 1,
        wei_decimals: decimals,
    });
}

#[test]
fn absent_row_still_has_rates_and_fifteen_dates() {
    let reply = user_fees(&USER, &exchange());
    assert_eq!(reply.daily.len(), 15);
    assert_eq!(reply.daily[0].date, day(2024, 2, 20));
    assert_eq!(reply.daily[9].date, day(2024, 2, 29));
    assert_eq!(reply.daily[14].date, day(2024, 3, 5));
    assert!(reply
        .daily
        .windows(2)
        .all(|w| w[0].date.succ_opt() == Some(w[1].date)));
    assert_eq!(
        [reply.cross, reply.add, reply.spot_cross, reply.spot_add],
        [1., 2., 3., 4.]
    );
    assert_eq!(reply.referral, 0.0625);
    assert!(reply.trial.is_none() && reply.next_trial.is_none() && reply.link.is_none());
    assert_eq!(reply.escrow, 0.);
    assert_eq!((reply.staking.bps, reply.staking.discount), (20., 0.));
}

#[test]
fn compact_maps_quote_decimals_and_ninety_days_across_leap_day() {
    let mut ex = exchange();
    quote(&mut ex, 6);
    let mut row = UserRow::default();
    row.since = Some(day(2024, 1, 1));
    row.credits = L1Map::Small([(QUOTE, credit(12_345_678)), (1, credit(999))].into());
    ex.fees.users.insert(USER, row);
    ex.links.0 = L1Map::Small([(USER, Link::Trading(OTHER))].into());
    let reply = user_fees(&USER, &ex);
    assert_eq!(reply.escrow, 12.345678);
    assert_eq!(reply.next_trial, Some(1_711_843_200_000));
    assert!(matches!(reply.link, Some(Link::Trading(OTHER))));
}

#[test]
fn tree_maps_unsigned_escrow_and_owned_link() {
    let mut ex = exchange();
    quote(&mut ex, 0);
    let mut row = UserRow::default();
    row.credits = L1Map::Large([(QUOTE, credit(u64::MAX))].into());
    ex.fees.users.insert(USER, row);
    ex.links.0 = L1Map::Large([(USER, Link::Requested(OTHER))].into());
    let reply = user_fees(&USER, &ex);
    drop(ex);
    assert!(matches!(reply.link, Some(Link::Requested(OTHER))));
    assert_eq!(reply.escrow, 18_446_744_073_709_551_616.0);
    assert!(reply.next_trial.is_none());
}

#[test]
fn non_quote_credit_needs_no_metadata_and_early_dates_clamp() {
    let mut ex = exchange();
    let mut row = UserRow::default();
    row.credits = L1Map::Small([(1, credit(15))].into());
    row.since = Some(day(1969, 1, 1));
    ex.fees.users.insert(USER, row);
    ex.fees.state_for = |u| FeeState {
        trial: Some(Trial {
            rates: ZERO,
            without: ZERO,
            end: day(1969, 12, 31),
        }),
        ..state(u)
    };
    let reply = user_fees(&USER, &ex);
    assert_eq!(reply.escrow, 0.);
    assert_eq!(reply.next_trial, Some(0));
    assert_eq!(reply.trial.unwrap().end, 0);
}

#[test]
fn active_trial_uses_its_own_rates_and_utc_midnight() {
    let mut ex = exchange();
    ex.fees.state_for = |u| FeeState {
        trial: Some(Trial {
            rates: Rates {
                cross: 5.,
                add: 6.,
                spot_cross: 7.,
                spot_add: 8.,
            },
            without: ZERO,
            end: day(2024, 2, 29),
        }),
        ..state(u)
    };
    let t = user_fees(&USER, &ex).trial.unwrap();
    assert_eq!([t.cross, t.add, t.spot_cross, t.spot_add], [5., 6., 7., 8.]);
    assert_eq!(t.end, 1_709_164_800_000);
}

#[test]
fn staking_takes_last_tier_through_equality() {
    let mut ex = exchange();
    ex.fees.staking = [10., 20., 30.]
        .map(|bps| StakingTier {
            bps,
            discount: bps / 100.,
        })
        .into();
    assert_eq!(user_fees(&USER, &ex).staking.discount, 0.2);
    ex.fees.state_for = |u| FeeState {
        staked: 9.,
        ..state(u)
    };
    assert_eq!(user_fees(&USER, &ex).staking.discount, 0.);
    ex.fees.state_for = |u| FeeState {
        staked: 31.,
        ..state(u)
    };
    assert_eq!(user_fees(&USER, &ex).staking.discount, 0.3);
    ex.fees.state_for = |u| FeeState {
        staked: f64::NAN,
        ..state(u)
    };
    assert_eq!(user_fees(&USER, &ex).staking.discount, 0.3);
}

#[test]
#[should_panic(expected = "Option::unwrap()")]
fn quote_without_token_metadata_panics() {
    let mut ex = exchange();
    let mut row = UserRow::default();
    row.credits = L1Map::Small([(QUOTE, credit(0))].into());
    ex.fees.users.insert(USER, row);
    user_fees(&USER, &ex);
}

#[test]
#[should_panic(expected = "`NaiveDate + TimeDelta` overflowed")]
fn trial_date_overflow_panics() {
    let mut ex = exchange();
    let mut row = UserRow::default();
    row.since = Some(NaiveDate::MAX);
    ex.fees.users.insert(USER, row);
    user_fees(&USER, &ex);
}
