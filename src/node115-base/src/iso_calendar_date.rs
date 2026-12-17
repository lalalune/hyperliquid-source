//! The date-only text accepted by the node #115 NaiveDate string visitor.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateError {
    OutOfRange,
    Invalid,
    TooShort,
    TooLong,
}

fn scan_digits(input: &str, max_digits: usize) -> Result<(i64, &str), DateError> {
    if input.is_empty() {
        return Err(DateError::TooShort);
    }
    let mut n = 0i64;
    let mut count = 0;
    for byte in input
        .bytes()
        .take(max_digits)
        .take_while(u8::is_ascii_digit)
    {
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(i64::from(byte - b'0')))
            .ok_or(DateError::OutOfRange)?;
        count += 1;
    }
    if count == 0 {
        return Err(DateError::Invalid);
    }
    Ok((n, &input[count..]))
}

fn dash(input: &str) -> Result<&str, DateError> {
    let input = input.trim_start();
    if input.is_empty() {
        return Err(DateError::TooShort);
    }
    input.strip_prefix('-').ok_or(DateError::Invalid)
}

/// Parse one complete date string and return the native-shaped packed date word.
/// Date fields permit whitespace at the format-item boundaries.
pub fn parse_date(input: &str) -> Result<u32, DateError> {
    let input = input.trim_start();
    let (digits, negative, year_width) = match input.as_bytes().first() {
        Some(b'-') => (&input[1..], true, usize::MAX),
        Some(b'+') => (&input[1..], false, usize::MAX),
        _ => (input, false, 4),
    };
    let (year, rest) = scan_digits(digits, year_width)?;
    let year =
        i32::try_from(if negative { -year } else { year }).map_err(|_| DateError::OutOfRange)?;

    let (month, rest) = scan_digits(dash(rest)?.trim_start(), 2)?;
    if !(1..=12).contains(&month) {
        return Err(DateError::OutOfRange);
    }
    let (day, rest) = scan_digits(dash(rest)?.trim_start(), 2)?;
    if !(1..=31).contains(&day) {
        return Err(DateError::OutOfRange);
    }
    if !rest.trim_start().is_empty() {
        return Err(DateError::TooLong);
    }
    if !(-262_143..=262_142).contains(&year) {
        return Err(DateError::OutOfRange);
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_lengths = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let month_index = month as usize - 1;
    if day > i64::from(month_lengths[month_index]) {
        return Err(DateError::OutOfRange);
    }
    let ordinal = month_lengths[..month_index].iter().sum::<i32>() + day as i32;
    let prior_year = year - 1;
    let ce_days = 365 * prior_year + prior_year.div_euclid(4) - prior_year.div_euclid(100)
        + prior_year.div_euclid(400)
        + ordinal;
    let packed = node115_daycount_date::node115_date_from_ce_days(ce_days);
    debug_assert_ne!(packed, 0);
    Ok(packed)
}
