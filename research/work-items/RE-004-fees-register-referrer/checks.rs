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
