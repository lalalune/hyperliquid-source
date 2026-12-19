use std::collections::BTreeMap;
use std::time::Duration;

use vaults::followers::{follower_lockup_until, FollowerLockup, FollowerMap, NaiveTimestamp};

#[test]
fn follower_lockup_until_preserves_and_exits_leap_seconds_without_extra_second() {
    let user = [0x11; 20];
    let leap_start = NaiveTimestamp {
        date_raw: NaiveTimestamp::UNIX_EPOCH.date_raw,
        secs: 59,
        nanos: 1_500_000_000,
    };
    let followers = FollowerMap::Large(BTreeMap::from([(
        user,
        FollowerLockup {
            lockup_start: leap_start,
        },
    )]));

    // Zero duration must leave a leap-second timestamp unchanged.
    assert_eq!(
        follower_lockup_until(&followers, &user, 0.0, |_| Duration::ZERO),
        leap_start
    );

    // Staying below 2_000_000_000 ns keeps the timestamp inside the leap second.
    assert_eq!(
        follower_lockup_until(&followers, &user, 0.25, |_| Duration::from_millis(250)),
        NaiveTimestamp {
            date_raw: NaiveTimestamp::UNIX_EPOCH.date_raw,
            secs: 59,
            nanos: 1_750_000_000,
        }
    );

    // Crossing 2_000_000_000 ns exits the leap second at second 60 (not 61).
    assert_eq!(
        follower_lockup_until(&followers, &user, 0.5, |_| Duration::from_millis(500)),
        NaiveTimestamp {
            date_raw: NaiveTimestamp::UNIX_EPOCH.date_raw,
            secs: 60,
            nanos: 0,
        }
    );

    // A full 24h lockup from a leap second lands at the same second on the next day.
    assert_eq!(
        follower_lockup_until(&followers, &user, 86_400.0, |_| Duration::from_secs(86_400)),
        NaiveTimestamp {
            date_raw: 0x00f6_402a,
            secs: 59,
            nanos: 500_000_000,
        }
    );

    // End-of-calendar leap second staying below 2e9 ns must not saturate to NaiveTimestamp::MAX.
    let end_leap = NaiveTimestamp {
        date_raw: 0x7fff_d6de,
        secs: 86_399,
        nanos: 1_500_000_000,
    };
    let end_followers = FollowerMap::Large(BTreeMap::from([(
        user,
        FollowerLockup {
            lockup_start: end_leap,
        },
    )]));
    assert_eq!(
        follower_lockup_until(&end_followers, &user, 0.25, |_| Duration::from_millis(250)),
        NaiveTimestamp {
            date_raw: 0x7fff_d6de,
            secs: 86_399,
            nanos: 1_750_000_000,
        }
    );
}
