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
    t.referrers.insert(
        OWNER,
        Referrer {
            code: "CODE".into(),
            users: L1Map::default(),
            left,
            period,
            quota,
        },
    );
    t
}

fn state(t: &FeeTracker) -> (u64, u64, usize) {
    let r = t.referrers.get(&OWNER).unwrap();
    (r.left, r.period, r.users.len())
}

#[test]
fn layout() {
    assert_eq!(
        (size_of::<Result<(), Failure>>(), align_of::<Failure>()),
        (112, 16)
    );
    assert_eq!(
        (size_of::<UserFees>(), offset_of!(UserFees, referrer)),
        (0xe0, 0xc4)
    );
    let tracker = [
        offset_of!(FeeTracker, users),
        offset_of!(FeeTracker, referrers),
        offset_of!(FeeTracker, codes),
    ];
    assert_eq!(tracker, [0xb0, 0xf8, 0x118]);
    assert_eq!(offset_of!(FeeTracker, period_millis), 0x170);
    let referrer = [
        offset_of!(Referrer, users),
        offset_of!(Referrer, left),
        offset_of!(Referrer, period),
    ];
    assert_eq!(referrer, [0x18, 0x38, 0x40]);
    assert_eq!(
        (
            offset_of!(Referrer, quota),
            size_of::<(Address, Referrer)>()
        ),
        (0x48, 0x68)
    );
}

#[test]
fn a_referral_is_recorded_once() {
    let mut t = tracker(5, 3, 0);
    assert!(set_referrer(&mut t, &USER, "CODE", &at(3999)).is_ok());
    assert_eq!(t.users[&USER].referrer, Some(OWNER));
    assert_eq!(state(&t), (4, 3, 1));
    assert_eq!(
        t.referrers.get(&OWNER).unwrap().users.get(&USER),
        Some(&at(3999))
    );
    assert!(matches!(
        set_referrer(&mut t, &USER, "CODE", &at(3999)),
        Err(Failure::AlreadySet)
    ));
    assert_eq!(state(&t), (4, 3, 1));
}

#[test]
fn an_unknown_code_or_own_code_does_not_create_the_user() {
    let mut t = tracker(5, 0, 0);
    // Codes are case sensitive.
    for code in ["code", "", "CODE2"] {
        assert!(matches!(
            set_referrer(&mut t, &USER, code, &at(0)),
            Err(Failure::UnknownCode)
        ));
    }
    assert!(matches!(
        set_referrer(&mut t, &OWNER, "CODE", &at(0)),
        Err(Failure::SelfReferral)
    ));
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
    assert!(matches!(
        set_referrer(&mut t, &USER, "CODE", &at(3000)),
        Err(Failure::Quota)
    ));
    assert_eq!(
        (t.users.len(), t.users[&USER].referrer, state(&t)),
        (1, None, (0, 3, 0))
    );
    // Any other period, earlier ones too, refills to the quota or to 1000.
    for (millis, quota, want) in [
        (4000, 1001, (1000, 4, 1)),
        (2999, 7, (999, 2, 1)),
        (-5000, 1000, (999, 0, 1)),
    ] {
        let mut t = tracker(0, 3, quota);
        assert!(set_referrer(&mut t, &USER, "CODE", &at(millis)).is_ok());
        assert_eq!(state(&t), want);
    }
    let mut t = tracker(5, 3, 0);
    t.period_millis = 0;
    assert!(matches!(
        set_referrer(&mut t, &USER, "CODE", &at(3000)),
        Err(Failure::Quota)
    ));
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
    t.referrers
        .get_mut(&OWNER)
        .unwrap()
        .users
        .insert(USER, at(1));
    assert!(set_referrer(&mut t, &USER, "CODE", &at(2)).is_ok());
    assert_eq!(state(&t), (4, 0, 1));
    assert_eq!(
        t.referrers.get(&OWNER).unwrap().users.get(&USER),
        Some(&at(2))
    );
}
// SPDX-License-Identifier: MIT
use model::{Mode, State, Status};
use referral_total::{TokenVolume, TokenVolumes, VolumeUser};
use register::register_referrer;

// Compare the actual two-representation maps against the prior #115 logical
// reconstruction, including inconsistent ownership of the old code.
fn scenario(
    count: u8,
    volume: Option<[u64; 2]>,
    tree: bool,
    existing: bool,
    owner: Option<Address>,
    modify: bool,
    code: &str,
) -> Status {
    let mut t = tracker(8, 9, 10);
    let mut m = State::default();
    t.codes = L1Map::default();
    t.referrers = L1Map::default();
    for n in 0..count {
        let key = Address([n + 10; 20]);
        let label = format!("fixture-{n}");
        assert!(register_referrer(&mut t, key, &label, 1, true).is_ok());
        assert_eq!(
            model::apply(&mut m, key.0, &label, 1, Mode::Modify),
            Status::Accepted
        );
    }
    if existing {
        assert!(register_referrer(&mut t, USER, "old", 10, true).is_ok());
        model::apply(&mut m, USER.0, "old", 10, Mode::Modify);
        let row = t.referrers.get_mut(&USER).unwrap();
        row.left = 8;
        row.period = 9;
        row.users.insert(OWNER, at(123));
        let r = m.referrers.get_mut(&USER.0).unwrap();
        r.remaining = 8;
        r.bucket = 9;
        r.history.insert(OWNER.0, [123, 0, 0]);
    }
    if let Some(address) = owner {
        t.codes.insert(code.to_owned(), address);
        m.codes.insert(code.to_owned(), address.0);
    }
    if let Some([a, b]) = volume {
        let rows = [(0, TokenVolume::new(a)), (1, TokenVolume::new(b))];
        let ledger = if tree {
            TokenVolumes::Tree(rows.into())
        } else {
            TokenVolumes::Deque(rows.into())
        };
        let row = t.users.entry(USER).or_default();
        row.volume = VolumeUser::new(ledger);
        m.volume_rows.insert(USER.0, [(0, a), (1, b)].into());
    }
    let expected = model::apply(
        &mut m,
        USER.0,
        code,
        u64::MAX,
        if modify { Mode::Modify } else { Mode::Register },
    );
    let actual = match register_referrer(&mut t, USER, code, u64::MAX, modify) {
        Ok(()) => Status::Accepted,
        Err(Failure::Length) => Status::CodeTooLong,
        Err(Failure::Volume) => Status::InsufficientVolume,
        Err(Failure::Registered) => Status::AlreadyRegistered,
        Err(Failure::Taken) => Status::CodeTaken,
        _ => panic!("unexpected failure"),
    };
    assert_eq!(actual, expected);
    assert_eq!(t.codes.len(), m.codes.len());
    for (name, address) in m.codes {
        assert_eq!(t.codes.get(&name), Some(&Address(address)));
    }
    assert_eq!(t.referrers.len(), m.referrers.len());
    for (address, record) in m.referrers {
        let row = t.referrers.get(&Address(address)).unwrap();
        assert_eq!(
            (&row.code, row.left, row.period, row.quota),
            (
                &record.code,
                record.remaining,
                record.bucket,
                record.configured_quota
            )
        );
        assert_eq!(row.users.len(), record.history.len());
        if !record.history.is_empty() {
            assert_eq!(row.users.get(&OWNER), Some(&at(123)));
        }
    }
    actual
}

#[test]
fn registration_matrix() {
    let mut cases = 0;
    for count in [0, 31, 32, 63, 64, 65] {
        for volume in [
            None,
            Some([0, 999999]),
            Some([1, 999999]),
            Some([u64::MAX, 1]),
        ] {
            for tree in [false, true] {
                for existing in [false, true] {
                    for owner in [None, Some(USER), Some(OWNER)] {
                        for modify in [false, true] {
                            for code in [
                                "",
                                "old",
                                "a\0b",
                                &"é".repeat(50),
                                &format!("{}x", "é".repeat(50)),
                            ] {
                                scenario(count, volume, tree, existing, owner, modify, code);
                                cases += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 2880);
}

#[test]
fn refusal_promotes_the_referrer_map_before_the_code_check() {
    let mut t = tracker(0, 0, 0);
    for i in 0..63 {
        assert!(
            register_referrer(&mut t, Address([i + 10; 20]), &format!("r{i}"), 0, true).is_ok()
        );
    }
    assert!(matches!(t.referrers, L1Map::Small(_)));
    assert!(matches!(
        register_referrer(&mut t, USER, "CODE", 0, true),
        Err(Failure::Taken)
    ));
    assert!(matches!(t.referrers, L1Map::Large(_)));
    assert!(matches!(t.codes, L1Map::Small(_)));
    assert_eq!((t.referrers.len(), t.codes.len()), (64, 64));
}
