use node115_base::production::client_age_window_open;

// Node #115 0x1566821..0x156686c. The branch is unsigned and only AX
// rotates. A taken branch advances the record instead of calling slot +0x28.
fn skips_table(seconds: u32) -> bool {
    let hours = ((u64::from(seconds) * 0x91a2_b3c5) >> 43) as u32;
    let minutes = ((u64::from(seconds) * 0x8888_8889) >> 37) as u32;
    let minute = minutes - ((minutes * 0x8889) >> 21) * 60;
    let index = hours * 60 + minute;
    let low = index.wrapping_mul(0xffff_eeef) as u16;
    low.rotate_right(2) < 0x445
}

#[test]
fn matches_monitor_branch_for_every_second_of_the_day() {
    let mut skipped = 0;
    for seconds in 0..86_400 {
        let skip = skips_table(seconds);
        skipped += u32::from(skip);
        assert_eq!(client_age_window_open(seconds), !skip, "second {seconds}");
    }
    assert_eq!(skipped, 1_440);
}

#[test]
fn skips_the_entire_first_minute_each_hour() {
    for hour in 0..24 {
        let start = hour * 3_600;
        assert!(!client_age_window_open(start));
        assert!(!client_age_window_open(start + 59));
        assert!(client_age_window_open(start + 60));
        assert!(client_age_window_open(start + 3_599));
    }
}
