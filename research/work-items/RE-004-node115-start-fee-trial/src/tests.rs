use super::*;
use std::mem::{align_of, offset_of, size_of};

#[test]
fn layout() {
    assert_eq!((size_of::<Result<(), Failure>>(), align_of::<Failure>()), (112, 16));
    assert_eq!((size_of::<VipTier>(), offset_of!(FeeTracker, maker), offset_of!(FeeTracker, stake)), (0x30, 0x18, 0x30));
    assert_eq!((offset_of!(FeeTracker, base), offset_of!(FeeTracker, users)), (0x68, 0xb0));
    assert_eq!(offset_of!(FeeTracker, trials_disabled), 0x188);
    assert_eq!((size_of::<UserFees>(), offset_of!(UserFees, last_trial_end)), (0xe0, 0xc0));
    assert_eq!((size_of::<Linked>(), offset_of!(Linked, user)), (0x40, 0x18));
}

fn rates(cross: f64, add: f64, spot_cross: f64, spot_add: f64) -> Rates {
    Rates { cross, add, spot_cross, spot_add }
}

fn day(n: i64) -> NaiveDate {
    NaiveDate::from_ymd_opt(2025, 1, 1).unwrap() + TimeDelta::days(n)
}

fn user(i: u8) -> Address {
    Address([i; 20])
}

const BASE: Rates = Rates { cross: 8.0, add: 4.0, spot_cross: 16.0, spot_add: 4.0 };

fn tracker() -> FeeTracker {
    let vip = |rates| VipTier { rates, after: [0; 2] };
    FeeTracker {
        vip: vec![vip(rates(6.0, 3.0, 12.0, 2.0)), vip(BASE)],
        maker: vec![(0.5, 1.0), (0.9, -1.0)],
        stake: vec![(10.0, 0.25), (100.0, 0.5)],
        before: [0; 4],
        base: BASE,
        middle: [0; 5],
        users: Users::new(),
        after: [0; 18],
        trials_disabled: false,
    }
}

/// The request keeps add before cross.
fn request(r: &Rates) -> Request {
    Request { text: [r.add, r.cross, r.spot_add, r.spot_cross].map(|x| x.to_string()) }
}

fn start(t: &mut FeeTracker, i: u8, r: &Rates) -> Result<(), Failure> {
    start_fee_trial(t, &user(i), &day(0), &request(r), None)
}

fn record(rates: Rates, stake: f64, last_trial_end: Option<NaiveDate>) -> UserFees {
    UserFees { state: Some(FeeState { rates, stake, trial: None, factor: 0.5 }), last_trial_end, ..Default::default() }
}

#[test]
fn admission() {
    let mut t = tracker();
    // Other cross rates, then known cross rates with add rates of no tier.
    for bad in [rates(6.0, 3.0, 16.0, 2.0), rates(6.0, 1.0, 12.0, -1.0), rates(6.0, 0.5, 12.0, 0.5)] {
        assert!(matches!(start(&mut t, 1, &bad), Err(Failure::RateNotFound)));
    }
    assert!(matches!(start(&mut t, 1, &BASE), Err(Failure::RatesAlreadyMet)));
    assert!(t.users.is_empty());
    for (i, good) in [(1, rates(6.0, 3.0, 12.0, 2.0)), (2, rates(6.0, -1.0, 12.0, -1.0)), (3, rates(8.0, 1.0, 16.0, 1.0))] {
        start(&mut t, i, &good).unwrap();
        let trial = Some(Trial { requested: good.clone(), replaced: BASE, end: day(14) });
        assert_eq!(t.users[&user(i)].state, Some(FeeState { rates: good.clone(), stake: 0.0, trial, factor: 1.0 }));
        assert!(matches!(start(&mut t, i, &good), Err(Failure::AlreadyStarted)));
    }
    t.trials_disabled = true;
    assert!(matches!(start(&mut t, 1, &BASE), Err(Failure::Disabled)));
}

#[test]
fn conversion_errors_pass_through() {
    let mut t = tracker();
    let mut r = request(&BASE);
    r.text[3] = "0".repeat(101);
    assert!(matches!(start_fee_trial(&mut t, &user(1), &day(0), &r, None), Err(Failure::TooLong(s)) if s == r.text[3]));
    r.text[0] = "x".into();
    assert!(matches!(start_fee_trial(&mut t, &user(1), &day(0), &r, None), Err(Failure::Number)));
}

#[test]
fn cooldown_is_ninety_days() {
    let mut t = tracker();
    for (i, last, ok) in [(1, -89, false), (2, -90, true)] {
        // The date counts without a fee record too.
        t.users.insert(user(i), UserFees { last_trial_end: Some(day(last)), ..Default::default() });
        match start(&mut t, i, &rates(6.0, 3.0, 12.0, 2.0)) {
            Ok(()) => assert!(ok),
            Err(error) => assert!(!ok && matches!(error, Failure::EndedTooRecently)),
        }
        assert_eq!(t.users[&user(i)].last_trial_end, Some(day(last)));
    }
}

#[test]
fn stake_discount_and_lower_current_rates() {
    let mut t = tracker();
    // Positive rates take the discount of the last tier reached, negative rates do not.
    let wanted = rates(6.0, -1.0, 12.0, -1.0);
    for (i, stake, cross, spot) in [(1, 9.0, 6.0, 12.0_f64), (2, 10.0, 4.5, 9.0), (3, 1e9, 3.0, 6.0)] {
        t.users.insert(user(i), record(rates(8.0, -2.0, 5.0, f64::NAN), stake, None));
        start(&mut t, i, &wanted).unwrap();
        let state = t.users[&user(i)].state.as_ref().unwrap();
        assert_eq!(state.rates, rates(cross, -2.0, spot.min(5.0), -1.0));
        assert_eq!((state.stake, state.factor), (stake, 0.5));
        assert_eq!(state.trial.as_ref().unwrap().requested, wanted);
    }
    // One better rate is enough; none is refused.
    for (i, current, ok) in [(4, rates(6.0, 3.0, 12.0, 2.5), true), (5, rates(6.0, 3.0, 12.0, 2.0), false)] {
        t.users.insert(user(i), record(current, 0.0, None));
        assert_eq!(start(&mut t, i, &rates(6.0, 3.0, 12.0, 2.0)).is_ok(), ok);
    }
}

#[test]
fn reserved_and_linked_users() {
    let mut t = tracker();
    for i in [0xfe, 0xff] {
        // Their own record is not read, and zero rates leave only a rebate to gain.
        t.users.insert(user(i), record(BASE, 1e9, None));
        assert!(matches!(start(&mut t, i, &rates(6.0, 3.0, 12.0, 2.0)), Err(Failure::RatesAlreadyMet)));
        start(&mut t, i, &rates(6.0, -1.0, 12.0, -1.0)).unwrap();
        let state = t.users[&user(i)].state.clone().unwrap();
        assert_eq!((state.rates, state.stake, state.factor), (rates(0.0, -1.0, 0.0, -1.0), 0.0, 0.0));
    }
    let linked = [5, 6].map(|i| Linked { before: [0; 3], user: user(i), after: [0; 5] }).into();
    let wanted = request(&rates(6.0, 3.0, 12.0, 2.0));
    t.users.insert(user(6), record(BASE, 7.0, Some(day(-1))));
    start_fee_trial(&mut t, &user(1), &day(0), &wanted, Some(&linked)).unwrap();
    let state = &t.users[&user(1)].state;
    assert!(state.is_some() && t.users[&user(5)].state == *state && t.users[&user(6)].state == *state);
    assert_eq!(t.users[&user(6)].last_trial_end, Some(day(-1)));
    assert!(remove(&mut t.users, &user(5)) && !remove(&mut t.users, &user(5)));
}
