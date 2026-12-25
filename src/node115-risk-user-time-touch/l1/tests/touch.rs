// SPDX-License-Identifier: MIT
use user_time_l1::{Holder, Rec, Time};

#[test]
fn consume_mixed_keys() {
    let mut owner = Holder {
        pad: [7; 12],
        users: Default::default(),
    };
    let mut old = Rec::default();
    old.a.push(91);
    old.d[4] = 37;
    old.time.frac = 77;
    owner.users.insert([255; 20], old);
    let mut untouched = Rec::default();
    untouched.time.secs = 19;
    owner.users.insert([1; 20], untouched);
    let time = Time {
        date: -1,
        secs: 86399,
        frac: 999_999_999,
    };
    owner.touch(Default::default(), &time);
    assert_eq!(owner.users.len(), 2);
    assert_eq!(owner.users[0].time.frac, 77);
    // Cross a B-tree leaf boundary, including a duplicate and an occupied key.
    let keys = (2..=255).rev().chain([0, 0]).map(|i| [i; 20]).collect();
    owner.touch(keys, &time);
    assert_eq!(owner.users.len(), 256);
    assert_eq!(owner.users[0].a, [91]);
    assert_eq!(owner.users[0].d[4], 37);
    assert_eq!(owner.users[1].time.secs, 19);
    assert_eq!(owner.pad, [7; 12]);
    for (i, (key, rec)) in owner.users.iter().enumerate() {
        let expected = match i {
            0 => 255,
            1 => 1,
            2 => 0,
            _ => i as u8 - 1,
        };
        assert_eq!(*key, [expected; 20]);
        if i != 1 {
            assert_eq!(
                (rec.time.date, rec.time.secs, rec.time.frac),
                (-1, 86399, 999_999_999)
            );
        }
        if i >= 2 {
            assert!(rec.a.is_empty() && rec.c.is_empty());
            assert_eq!(rec.b, [0; 2]);
            assert_eq!(rec.d, [0; 5]);
        }
    }
}
