//! Packed date for the header reader at #115 0x4ece880 via 0x64dfff0.
//! Count from January 1 of year one. Each complete 400-year period
//! ends with a leap year, so the last day stays in century four.

pub(crate) fn packed_date(ce_day: i32) -> u32 {
    let day = i64::from(ce_day) - 1;
    let cycle = day.div_euclid(146_097);
    let within = day.rem_euclid(146_097);
    let century = (within / 36_524).min(3);
    let in_century = within - century * 36_524;
    let quad = in_century / 1_461;
    let in_quad = in_century % 1_461;
    // The final day of a 1461-day group is ordinal 366 of year four.
    let single = (in_quad / 365).min(3);
    let year = 400 * cycle + 100 * century + 4 * quad + single + 1;
    if !(-262_143..=262_142).contains(&year) {
        return 0;
    }
    let offset = in_quad - 365 * single;
    let leap = single == 3 && (quad != 24 || century == 3);
    // The flag table at 0x46be3b repeats every cycle. Year one starts
    // with low bits 6, advancing once per elapsed day before January 1.
    let flags = (within - offset + 5) % 7 + 1 + if leap { 0 } else { 8 };
    ((year as u32) << 13) | (((offset + 1) as u32) << 4) | flags as u32
}
