use super::*;
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use std::mem::{offset_of, size_of};

#[test]
fn layout() {
    assert_eq!((size_of::<PerpVenue>(), offset_of!(PerpVenue, users)), (0x510, 0x60));
    assert_eq!((offset_of!(PerpVolume, scaled), offset_of!(PerpVolume, raw)), (0x50, 0x58));
    assert_eq!((offset_of!(SpotVolume, scaled), offset_of!(SpotVolume, raw)), (0x40, 0x48));
    assert_eq!((offset_of!(Compact, now), offset_of!(Extended, now)), (0x60, 0x60));
    assert_eq!((offset_of!(Compact, spot), offset_of!(Extended, spot)), (0x3f0, 0x3f0));
    assert_eq!((offset_of!(Compact, perps), offset_of!(Extended, perps)), (0x7c0, 0x1330));
    assert_eq!((offset_of!(Compact, schedules), offset_of!(Extended, schedules)), (0x3fa8, 0x4b18));
    assert_eq!((size_of::<Schedule>(), offset_of!(Schedule, deadline)), (24, 8));
}

const NOW_MS: u64 = 1_700_000_000_000;

fn user(i: u8) -> Address {
    Address([i; 20])
}

fn now() -> NaiveDateTime {
    from_unix_millis(NOW_MS).unwrap()
}

fn state<const GAP: usize>(now: NaiveDateTime) -> State<GAP> {
    let perp = |scaled, raw| PerpVolume { scaled, raw, ..Default::default() };
    let spot = |scaled, raw| SpotVolume { scaled, raw, ..Default::default() };
    let venue = |rows: Vec<(u8, PerpVolume)>| PerpVenue {
        before: [0; 12],
        users: rows.into_iter().map(|(i, row)| (user(i), row)).collect(),
        after: [0; 141],
    };
    State {
        before: [0; 12],
        now: Sample(now),
        middle: [0; 225],
        spot: [(user(1), spot(1, 5)), (user(2), spot(0, 1)), (user(4), spot(u64::MAX, 0))].into_iter().collect(),
        between: [0; GAP],
        perps: vec![
            venue(vec![]),
            venue(vec![(1, perp(60_000_000, u64::MAX)), (2, perp(99_999_999, 0)), (4, perp(7, 0))]),
            venue(vec![(1, perp(39_999_999, 9)), (3, perp(100_000_000, 0))]),
        ],
        after: [0; 1786],
        schedules: L1Map::new(),
    }
}

type Request<const GAP: usize> = fn(&mut State<GAP>, &Address, Option<u64>) -> Result<(), Failure>;

fn cases<const GAP: usize>(request: Request<GAP>) {
    let mut s = state::<GAP>(now());
    let at = |ms: u64| Some(NOW_MS + ms);

    // The volume check comes first, also for a clear.
    for at in [None, at(60_000), Some(u64::MAX)] {
        assert!(matches!(request(&mut s, &user(2), at), Err(Failure::LowVolume(v)) if v == 999_999.99));
        assert!(matches!(request(&mut s, &user(9), at), Err(Failure::LowVolume(v)) if v == 0.0));
    }
    // Clearing an absent schedule does not insert one.
    assert!(request(&mut s, &user(1), None).is_ok());
    assert!(s.schedules.is_empty());

    // The deadline must be strictly more than five seconds ahead.
    assert!(matches!(request(&mut s, &user(1), at(5_000)), Err(Failure::TooSoon)));
    assert!(matches!(request(&mut s, &user(1), Some(0)), Err(Failure::TooSoon)));
    assert!(s.schedules.is_empty());
    assert!(request(&mut s, &user(1), at(5_001)).is_ok());
    let stored = |s: &State<GAP>, i| s.schedules.get(&user(i)).map(|row| (row.fired, row.deadline.map(|at| at.0)));
    assert_eq!(stored(&s, 1), Some((0, Some(now() + TimeDelta::milliseconds(5_001)))));

    // An invalid time is reported before the deadline check and changes nothing.
    let Err(Failure::Time(error)) = request(&mut s, &user(1), Some(u64::MAX)) else { panic!() };
    assert_eq!(error.to_string(), "from_unix_millis: out-of-range input 18446744073709551615");
    assert_eq!(stored(&s, 1), Some((0, Some(now() + TimeDelta::milliseconds(5_001)))));

    // Nine triggers still pass. Ten do not, but a clear remains possible.
    s.schedules.get_mut(&user(1)).unwrap().fired = 9;
    assert!(request(&mut s, &user(1), at(7_000)).is_ok());
    assert_eq!(stored(&s, 1), Some((9, Some(now() + TimeDelta::milliseconds(7_000)))));
    s.schedules.get_mut(&user(1)).unwrap().fired = 10;
    assert!(matches!(request(&mut s, &user(1), at(8_000)), Err(Failure::TooManyTriggers)));
    assert!(matches!(request(&mut s, &user(1), at(5_000)), Err(Failure::TooSoon)));
    assert_eq!(stored(&s, 1), Some((10, Some(now() + TimeDelta::milliseconds(7_000)))));
    assert!(request(&mut s, &user(1), None).is_ok());
    assert_eq!(stored(&s, 1), Some((10, None)));

    // A user without a spot row, and one whose sum saturates.
    assert!(request(&mut s, &user(3), at(6_000)).is_ok());
    assert!(request(&mut s, &user(4), at(6_000)).is_ok());

    // Past the calendar end the limit is the last representable time.
    let end = NaiveDate::MAX.and_hms_opt(23, 59, 58).unwrap();
    let mut s = state::<GAP>(end);
    assert!(matches!(request(&mut s, &user(1), at(60_000)), Err(Failure::TooSoon)));
}

#[test]
fn requests_in_both_layouts() {
    cases(request_compact);
    cases(request_extended);
}
