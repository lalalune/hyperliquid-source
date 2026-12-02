use node115_oracle_entry_lifecycle::{FlatEntries, Selector, TimeDifference};

fn timestamp(year: i32, ordinal: u32, seconds: u32, nanos: u32) -> [u8; 12] {
    let mut result = [0u8; 12];
    let date = (year << 13) | ((ordinal as i32) << 4) | 3;
    result[..4].copy_from_slice(&date.to_le_bytes());
    result[4..8].copy_from_slice(&seconds.to_le_bytes());
    result[8..].copy_from_slice(&nanos.to_le_bytes());
    result
}

#[test]
fn stored_entry_obeys_strict_elapsed_threshold_across_year_end() {
    let mut rows = FlatEntries::empty(2, 1);
    let first = timestamp(1999, 365, 86391, 1);
    let equal = timestamp(2000, 1, 1, 1);
    let over = timestamp(2000, 1, 1, 2);
    rows.write_selected(Selector::Zero, first).unwrap();
    let e = rows.write_selected(Selector::Zero, equal).unwrap();
    assert_eq!(e.timing(7).unwrap().elapsed_seconds, 10.0);
    assert!(!e.timing(7).unwrap().request_code_8);
    let e = rows.write_selected(Selector::Zero, over).unwrap();
    assert_eq!(e.first, first);
    assert!(e.timing(7).unwrap().request_code_8);
    assert!(!e.timing(2).unwrap().returned_flag);
    assert!(!e.timing(2).unwrap().request_code_8);
    let mut unordered = e.clone();
    unordered.threshold = f64::NAN;
    assert!(!unordered.timing(1).unwrap().request_code_8);
    std::mem::swap(&mut unordered.first, &mut unordered.latest);
    assert_eq!(unordered.timing(1).unwrap().elapsed_seconds.to_bits(), 0);
}

#[test]
fn normalized_pair_and_native_zero_day_edge() {
    let leap = timestamp(-400, 60, 59, 1_750_000_000);
    let after = timestamp(-400, 60, 60, 250_000_000);
    let forward = TimeDifference::between(&after, &leap).unwrap();
    assert_eq!((forward.seconds, forward.nanoseconds), (0, 500_000_000));
    let reverse = TimeDifference::between(&leap, &after).unwrap();
    assert_eq!((reverse.seconds, reverse.nanoseconds), (-1, 500_000_000));
    let invalid = timestamp(400, 0, 0, 0);
    assert!(TimeDifference::between(&after, &invalid).is_none());
    assert!(TimeDifference::between(&invalid, &after).is_none());
    let mut flags = leap;
    flags[0] ^= 15;
    assert_eq!(TimeDifference::between(&flags, &leap).unwrap().seconds, 0);
}
