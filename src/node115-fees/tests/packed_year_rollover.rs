use node115_fees::rate_selection_triplets::{
    PackedNaiveDate, RecordingTripletOverflows, rolling_window_packed,
};
use std::collections::BTreeMap;

#[test]
fn december_keys_agree_with_node_year_table() {
    let table = include_str!("../../../research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115/packed-year-rollover/oracle.txt")
        .lines().last().unwrap().strip_prefix("flags ").unwrap();
    assert_eq!(table.len(), 800);
    for (year, pair) in (2000..2400).zip(table.as_bytes().chunks_exact(2)) {
        let flags = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
        let jan = PackedNaiveDate::from_year_ordinal(year + 1, 1).unwrap();
        let dec = jan.checked_sub_days(1).unwrap();
        assert_eq!(dec.flags(), u32::from(flags), "{year}");
    }
}

#[test]
fn january_window_reads_december_and_ignores_zero_weekday_decoy() {
    let rows = BTreeMap::from([(0xfc76df, (11, 23)), (0xfc76d8, (91, 92))]);
    let mut sink = RecordingTripletOverflows::default();
    let sum = rolling_window_packed(Some(&rows), 0xfc8011, 14, &mut sink).unwrap();
    assert_eq!(sum, (11, 23));
    assert!(sink.0.is_empty());
}
