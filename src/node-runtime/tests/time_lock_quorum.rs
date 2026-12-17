use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use node_runtime::time_lock::{Release, TimeLockRecord, check_active};

const HASH: [u8; 32] = [0x53; 32];

fn record(social: bool, quorum: bool) -> TimeLockRecord {
    TimeLockRecord {
        binary_hash: HASH,
        seen_time: NaiveDate::from_ymd_opt(2024, 2, 27)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap(),
        socially_verified: social,
        quorum_verified: quorum,
    }
}

#[test]
fn unsigned_floor_and_full_hash_precede_quorum() {
    let now = NaiveDateTime::MIN;
    assert_eq!(check_active(7, &HASH, now, []), None);
    for byte in 0..32 {
        let mut different = record(true, true);
        different.binary_hash[byte] ^= 1;
        let skipped = [(6, record(true, true)), (7, different)];
        assert_eq!(check_active(7, &HASH, now, skipped), None, "byte {byte}");
    }
    let high = 1_u64 << 63;
    let mut different = record(false, true);
    different.binary_hash[31] ^= 1;
    let records = [(7, different), (high, record(false, true))];
    assert_eq!(
        check_active(7, &HASH, now, records),
        Some((high, Release::Allowed))
    );
}

#[test]
fn quorum_bypasses_both_deadline_and_social_verification() {
    let deadline = NaiveDate::from_ymd_opt(2024, 3, 1)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap();
    let early = deadline - TimeDelta::nanoseconds(1);
    for social in [false, true] {
        for now in [early, deadline] {
            let records = [(7, record(social, true))];
            assert_eq!(
                check_active(7, &HASH, now, records),
                Some((7, Release::Allowed))
            );
        }
    }
}

#[test]
fn first_match_is_final_even_when_rejected() {
    let seen = record(false, false).seen_time;
    let deadline = seen + TimeDelta::days(3);
    for (now, social, expected) in [
        (seen, false, Release::TooEarly),
        (seen, true, Release::TooEarly),
        (deadline, false, Release::Unverified),
        (deadline, true, Release::Allowed),
    ] {
        let mut records = [(9, record(social, false)), (8, record(true, true))].into_iter();
        assert_eq!(
            check_active(7, &HASH, now, &mut records),
            Some((9, expected))
        );
        assert_eq!(records.len(), 1);
    }
}
