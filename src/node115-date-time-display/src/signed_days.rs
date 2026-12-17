#![no_std]

/// Shift a packed date by signed days. Zero denotes an unrepresentable result.
/// The raw fast path trusts the common-year bit even for inconsistent dates.
/// A zero ordinal at a cycle boundary panics on the slow path.
pub fn shift_date(date: u32, days: i32) -> u32 {
    let ordinal = (date >> 4) & 511;
    let length = 366 - ((date >> 3) & 1);
    if let Some(next) = days.checked_add(ordinal as i32) {
        if (1..=length).contains(&(next as u32)) {
            return (date & !0x1ff0) | ((next as u32) << 4);
        }
    }

    let year = (date as i32) >> 13;
    let y = year.rem_euclid(400);
    let start = y * 365 + (y + 3) / 4 - (y + 99) / 100 + (y + 399) / 400;
    let within = (start as u32 + ordinal).checked_sub(1).unwrap();
    let Some(relative) = days.checked_add(within as i32) else {
        return 0;
    };
    // Apply the cycle origin in wide arithmetic before narrowing to CE days.
    let ce = i64::from(year.div_euclid(400)) * 146097 + i64::from(relative) - 365;
    i32::try_from(ce).map_or(0, |day| {
        node115_daycount_date::node115_date_from_ce_days(day)
    })
}
