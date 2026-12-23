//! Replays rows interpreted from node #115's `Vault::relationship_equity_helper` / `lockup_until`
//! (`0x44acdc0..0x44ad02c`, RE-001-node115-vaults-behavior-followers).

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use vaults::followers::{follower_lockup_until, FollowerLockup, FollowerMap, NaiveTimestamp};
use vaults::Address;

fn address(text: &str) -> Address {
    let mut bytes = [0u8; 20];
    bytes[12..].copy_from_slice(&text.parse::<u64>().unwrap().to_be_bytes());
    bytes
}

fn hex_u32(text: &str) -> u32 {
    u32::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

fn hex_u64(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

fn build_map(spec: &str, entries: &[(Address, FollowerLockup)]) -> FollowerMap<FollowerLockup> {
    if spec == "btree" {
        let mut map = BTreeMap::new();
        for &(key, val) in entries {
            map.insert(key, val);
        }
        FollowerMap::Large(map)
    } else {
        let parts: Vec<&str> = spec.split(':').collect();
        assert_eq!(parts[0], "deque", "unexpected map_kind {spec}");
        let cap: usize = parts[1].parse().unwrap();
        let head: usize = parts[2].parse().unwrap();
        let mut deque = VecDeque::with_capacity(cap.max(entries.len()));
        for _ in 0..head {
            deque.push_back((
                [0u8; 20],
                FollowerLockup {
                    lockup_start: NaiveTimestamp::UNIX_EPOCH,
                },
            ));
            deque.pop_front();
        }
        for &(key, val) in entries {
            deque.push_back((key, val));
        }
        FollowerMap::Small(deque)
    }
}

#[test]
fn relationship_equity_helper_matches_interpreted_binary_rows() {
    // The existing rows deliberately inject a duration to isolate date arithmetic.
    // Replay the same inputs with the two duration FDEs interpreted, too.
    let mut changes = BTreeMap::new();
    for line in include_str!("relationship_equity_duration_115.tsv")
        .lines()
        .skip(1)
    {
        let fields: Vec<_> = line.split('\t').collect();
        let index: usize = fields[0].parse().unwrap();
        let expiry = NaiveTimestamp {
            date_raw: hex_u32(fields[1]) as i32,
            secs: fields[2].parse().unwrap(),
            nanos: fields[3].parse().unwrap(),
        };
        assert!(changes.insert(index, expiry).is_none());
    }
    assert_eq!(changes.len(), 51);
    let mut checked = 0usize;
    let mut misses = 0usize;
    let mut saturated = 0usize;
    for row in include_str!("relationship_equity_helper_115.tsv")
        .lines()
        .skip(1)
    {
        let field: Vec<&str> = row.split('\t').collect();
        let map_spec = field[0];
        let user = address(field[1]);
        let entries: Vec<(Address, FollowerLockup)> = field[2]
            .split(',')
            .filter(|item| *item != "-")
            .map(|item| {
                let parts: Vec<&str> = item.split(':').collect();
                (
                    address(parts[0]),
                    FollowerLockup {
                        lockup_start: NaiveTimestamp {
                            date_raw: hex_u32(parts[1]) as i32,
                            secs: parts[2].parse().unwrap(),
                            nanos: parts[3].parse().unwrap(),
                        },
                    },
                )
            })
            .collect();
        let lockup_secs_bits = hex_u64(field[3]);
        let dur_secs: u64 = field[4].parse().unwrap();
        let dur_nanos: u32 = field[5].parse().unwrap();
        let expected = NaiveTimestamp {
            date_raw: hex_u32(field[6]) as i32,
            secs: field[7].parse().unwrap(),
            nanos: field[8].parse().unwrap(),
        };
        let expected_called = field[9] == "1";

        let followers = build_map(map_spec, &entries);
        let mut called = false;
        let got = follower_lockup_until(&followers, &user, f64::from_bits(lockup_secs_bits), |s| {
            assert_eq!(s.to_bits(), lockup_secs_bits, "{row}");
            called = true;
            Duration::new(dur_secs, dur_nanos)
        });

        assert_eq!(got, expected, "{row}");
        assert_eq!(called, expected_called, "{row}");
        if !called {
            assert_eq!(got, NaiveTimestamp::UNIX_EPOCH, "{row}");
            misses += 1;
        }
        if got == NaiveTimestamp::MAX {
            saturated += 1;
        }
        checked += 1;
        let native = changes.remove(&checked).unwrap_or(expected);
        assert_eq!(
            followers.lockup_until(&user, f64::from_bits(lockup_secs_bits)),
            native,
            "{row}"
        );
    }
    assert_eq!(checked, 327);
    assert!(changes.is_empty());
    assert!(misses > 15, "too few non-follower misses: {misses}");
    assert!(
        saturated > 10,
        "too few NaiveDateTime::MAX saturations: {saturated}"
    );
}

#[test]
fn lockup_converts_seconds_before_the_signed_nanosecond_cap() {
    let user = address("7");
    let start = NaiveTimestamp::UNIX_EPOCH;
    let entries = [(
        user,
        FollowerLockup {
            lockup_start: start,
        },
    )];
    for whole in [0, 1, 20, 3600] {
        let followers = build_map(if whole % 2 == 1 { "btree" } else { "deque:2:0" }, &entries);
        for odd in (1..1024u64).step_by(2) {
            let seconds = f64::from(whole) + odd as f64 / 1024.0;
            let lower = (odd * 1_000_000_000 / 1024) as u32;
            let expected = NaiveTimestamp {
                secs: whole,
                nanos: lower + (lower & 1),
                ..start
            };
            assert_eq!(
                followers.lockup_until(&user, seconds),
                expected,
                "{seconds}"
            );
        }
    }

    let followers = build_map("deque:2:0", &entries);
    for seconds in [-1.0, f64::NEG_INFINITY, f64::NAN, f64::INFINITY, f64::MAX] {
        assert_eq!(followers.lockup_until(&user, seconds), start);
    }
    // 2^64 seconds retries as u64::MAX microseconds, then saturates to i64::MAX ns.
    let cutoff = 2.0_f64.powi(64);
    assert_eq!(followers.lockup_until(&address("8"), cutoff), start);
    assert_eq!(
        followers.lockup_until(&user, cutoff),
        NaiveTimestamp {
            date_raw: 0x011a_c659,
            secs: 85_636,
            nanos: 854_775_807,
        }
    );
}

#[test]
fn lockup_after_native_vault_readback() {
    // The #115 reader can reject a duration before the time conversion.
    // For accepted values the evaluator adds one epoch follower at +0x50,
    // retaining the original decoded binary64 word at +0x78.
    let user = [0; 20];
    let follower = FollowerLockup {
        lockup_start: NaiveTimestamp::UNIX_EPOCH,
    };
    let followers = FollowerMap::Small(VecDeque::from([(user, follower)]));
    let rows = include_str!(
        "../../../research/work-items/RE-010-node115-vault-withdrawal/lockup-wire/writers.tsv"
    );
    let mut accepted = 0;
    for row in rows.lines().skip(1) {
        let parts: Vec<_> = row.split('\t').collect();
        if parts[3] != "-" {
            let seconds = f64::from_bits(hex_u64(parts[0]));
            let t = followers.lockup_until(&user, seconds);
            assert_eq!(
                format!("{}:{}:{}", t.date_raw, t.secs, t.nanos),
                parts[3],
                "{row}"
            );
            accepted += 1;
        }
    }
    assert_eq!(accepted, 14);
}
