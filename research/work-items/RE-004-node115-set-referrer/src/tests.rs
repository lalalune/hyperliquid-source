use super::*;
use chrono::DateTime;
use std::mem::{align_of, offset_of, size_of};

const USER: Address = Address([1; 20]);
const OWNER: Address = Address([2; 20]);

/// A time in milliseconds since 1970.
fn at(millis: i64) -> NaiveDateTime {
    DateTime::from_timestamp_millis(millis).unwrap().naive_utc()
}

fn tracker(left: u64, period: u64, quota: u64) -> FeeTracker {
    let mut t = FeeTracker {
        before: [0; 22],
        users: Users::default(),
        referrers: L1Map::default(),
        codes: L1Map::default(),
        between: [0; 7],
        period_millis: 1000,
    };
    t.codes.insert("CODE".into(), OWNER);
    t.referrers.insert(OWNER, Referrer { code: "CODE".into(), users: L1Map::default(), left, period, quota });
    t
}

fn state(t: &FeeTracker) -> (u64, u64, usize) {
    let r = t.referrers.get(&OWNER).unwrap();
    (r.left, r.period, r.users.len())
}

#[test]
fn layout() {
    assert_eq!((size_of::<Result<(), Failure>>(), align_of::<Failure>()), (112, 16));
    assert_eq!((size_of::<UserFees>(), offset_of!(UserFees, referrer)), (0xe0, 0xc4));
    let tracker = [offset_of!(FeeTracker, users), offset_of!(FeeTracker, referrers), offset_of!(FeeTracker, codes)];
    assert_eq!(tracker, [0xb0, 0xf8, 0x118]);
    assert_eq!(offset_of!(FeeTracker, period_millis), 0x170);
    let referrer = [offset_of!(Referrer, users), offset_of!(Referrer, left), offset_of!(Referrer, period)];
    assert_eq!(referrer, [0x18, 0x38, 0x40]);
    assert_eq!((offset_of!(Referrer, quota), size_of::<(Address, Referrer)>()), (0x48, 0x68));
}

#[test]
fn a_referral_is_recorded_once() {
    let mut t = tracker(5, 3, 0);
    assert!(set_referrer(&mut t, &USER, "CODE", &at(3999)).is_ok());
    assert_eq!(t.users[&USER].referrer, Some(OWNER));
    assert_eq!(state(&t), (4, 3, 1));
    assert_eq!(t.referrers.get(&OWNER).unwrap().users.get(&USER), Some(&at(3999)));
    assert!(matches!(set_referrer(&mut t, &USER, "CODE", &at(3999)), Err(Failure::AlreadySet)));
    assert_eq!(state(&t), (4, 3, 1));
}

#[test]
fn an_unknown_code_or_own_code_does_not_create_the_user() {
    let mut t = tracker(5, 0, 0);
    // Codes are case sensitive.
    for code in ["code", "", "CODE2"] {
        assert!(matches!(set_referrer(&mut t, &USER, code, &at(0)), Err(Failure::UnknownCode)));
    }
    assert!(matches!(set_referrer(&mut t, &OWNER, "CODE", &at(0)), Err(Failure::SelfReferral)));
    assert!(t.users.is_empty());
}

#[test]
fn an_owner_without_a_record_gives_success_without_a_referrer() {
    let mut t = tracker(5, 0, 0);
    t.referrers = L1Map::Large(BTreeMap::new());
    assert!(set_referrer(&mut t, &USER, "CODE", &at(0)).is_ok());
    assert_eq!((t.users.len(), t.users[&USER].referrer), (1, None));
}

#[test]
fn the_quota_belongs_to_one_period() {
    // Nothing left in the same period: the user row exists, but nothing else changed.
    let mut t = tracker(0, 3, 0);
    assert!(matches!(set_referrer(&mut t, &USER, "CODE", &at(3000)), Err(Failure::Quota)));
    assert_eq!((t.users.len(), t.users[&USER].referrer, state(&t)), (1, None, (0, 3, 0)));
    // Any other period, earlier ones too, refills to the quota or to 1000.
    for (millis, quota, want) in [(4000, 1001, (1000, 4, 1)), (2999, 7, (999, 2, 1)), (-5000, 1000, (999, 0, 1))] {
        let mut t = tracker(0, 3, quota);
        assert!(set_referrer(&mut t, &USER, "CODE", &at(millis)).is_ok());
        assert_eq!(state(&t), want);
    }
    let mut t = tracker(5, 3, 0);
    t.period_millis = 0;
    assert!(matches!(set_referrer(&mut t, &USER, "CODE", &at(3000)), Err(Failure::Quota)));
    assert_eq!(state(&t), (5, 3, 0));
}

#[test]
fn many_users_move_the_rows_to_a_tree() {
    let mut t = tracker(200, 0, 0);
    for n in 10..110 {
        assert!(set_referrer(&mut t, &Address([n; 20]), "CODE", &at(i64::from(n))).is_ok());
    }
    let record = t.referrers.get(&OWNER).unwrap();
    assert!(matches!(record.users, L1Map::Large(_)));
    assert_eq!(state(&t), (100, 0, 100));
    for n in 10..110 {
        assert_eq!(record.users.get(&Address([n; 20])), Some(&at(i64::from(n))));
    }
}

#[test]
fn old_history_is_replaced() {
    let mut t = tracker(5, 0, 0);
    t.referrers.get_mut(&OWNER).unwrap().users.insert(USER, at(1));
    assert!(set_referrer(&mut t, &USER, "CODE", &at(2)).is_ok());
    assert_eq!(state(&t), (4, 0, 1));
    assert_eq!(t.referrers.get(&OWNER).unwrap().users.get(&USER), Some(&at(2)));
}
