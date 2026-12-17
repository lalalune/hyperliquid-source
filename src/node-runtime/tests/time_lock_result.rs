use chrono::{NaiveDateTime, TimeDelta};
use node_runtime::{Chain, firewall::TimeLockInput, time_lock::TimeLockRecord};

const HASH: [u8; 32] = [0x53; 32];

fn input(publisher: bool, active: u64) -> TimeLockInput {
    TimeLockInput {
        last: 23,
        active,
        chain: Chain::Local,
        publisher,
    }
}

fn record(social: bool, quorum: bool) -> TimeLockRecord {
    TimeLockRecord {
        binary_hash: HASH,
        seen_time: NaiveDateTime::MIN,
        socially_verified: social,
        quorum_verified: quorum,
    }
}

#[test]
fn allowed_index_is_saved_as_plain_decimal_in_the_local_kind_directory() {
    for (publisher, expected) in [
        (false, "home/hyperliquid_data/visor_time_lock/active"),
        (
            true,
            "home/hyperliquid_data/publisher_visor_time_lock/active",
        ),
    ] {
        for (index, digits) in [
            (0, "0"),
            (9, "9"),
            (10, "10"),
            (999, "999"),
            (1000, "1000"),
            (10_000, "10000"),
            (10_000_001, "10000001"),
            (u64::MAX, "18446744073709551615"),
        ] {
            let mut state = input(publisher, 0);
            let mut saved = false;
            state.check_and_publish_active(
                "home",
                &HASH,
                NaiveDateTime::MIN,
                [(index, record(false, true))],
                |bytes, path| {
                    assert_eq!(bytes, digits.as_bytes());
                    assert_eq!(path, expected);
                    saved = true;
                    0
                },
            );
            assert!(saved);
            assert_eq!(state, input(publisher, index));
        }
    }
}

#[test]
fn only_a_zero_writer_result_commits_the_first_match() {
    let deadline = NaiveDateTime::MIN + TimeDelta::days(3);
    for status in [0, 1, 1 << 32, u64::MAX] {
        let mut state = input(false, 7);
        let mut records = [(9, record(true, false)), (11, record(false, true))].into_iter();
        let mut saved = false;
        state.check_and_publish_active("home/", &HASH, deadline, &mut records, |bytes, path| {
            assert_eq!(bytes, b"9");
            assert_eq!(path, "home//hyperliquid_data/visor_time_lock/active");
            saved = true;
            status
        });
        assert!(saved);
        assert_eq!(records.len(), 1);
        assert_eq!(state, input(false, if status == 0 { 9 } else { 7 }));
    }
}

#[test]
fn exhaustion_and_both_denials_skip_publication() {
    let early = NaiveDateTime::MIN;
    let deadline = early + TimeDelta::days(3);
    let mut state = input(true, 7);
    for (now, records) in [
        (early, vec![]),
        (early, vec![(6, record(true, true))]),
        (
            early,
            vec![(8, record(true, false)), (9, record(true, true))],
        ),
        (
            deadline,
            vec![(8, record(false, false)), (9, record(true, true))],
        ),
    ] {
        state.check_and_publish_active("home", &HASH, now, records, |_, _| {
            panic!("unexpected save")
        });
        assert_eq!(state, input(true, 7));
    }
}
