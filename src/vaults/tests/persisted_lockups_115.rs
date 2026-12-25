//! #115 0x1aec430 → 0x44acdc0. The parent decoded the follower and both
//! clocks from the same Vault input, without replacing the in-memory map.
use std::collections::VecDeque;
use vaults::followers::{FollowerLockup, FollowerMap, NaiveTimestamp};

fn stamp(text: &str) -> NaiveTimestamp {
    let mut words = text.split(':');
    NaiveTimestamp {
        date_raw: words.next().unwrap().parse().unwrap(),
        secs: words.next().unwrap().parse().unwrap(),
        nanos: words.next().unwrap().parse().unwrap(),
    }
}

#[test]
fn expiry_uses_the_persisted_last_deposit() {
    let rows = include_str!(
        "../../../research/work-items/RE-010-node115-vault-withdrawal/vault-rows/records.tsv"
    );
    let mut user = [0; 20];
    user[19] = 7;
    let mut checked = 0;
    for row in rows.lines().skip(1) {
        let columns: Vec<_> = row.split('\t').collect();
        let duration = f64::from_bits(u64::from_str_radix(columns[1], 16).unwrap());
        let expiry = |lockup_start| {
            let entry = FollowerLockup { lockup_start };
            let users = FollowerMap::Small(VecDeque::from([(user, entry)]));
            users.lockup_until(&user, duration)
        };
        let expected = stamp(columns[4]);
        assert_eq!(expiry(stamp(columns[3])), expected, "{row}");
        assert_ne!(expiry(stamp(columns[2])), expected, "entry clock used");
        checked += 1;
    }
    assert_eq!(checked, 22);
}
