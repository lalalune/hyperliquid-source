#![no_std]
use epoch_fallback::{Error, Fields};
use stamp_writer::Stamp;

/// January through December for a Gregorian year.
pub fn lengths(year: i32) -> [u32; 12] {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    [
        31,
        28 + u32::from(leap),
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
    ]
}

/// Full year and ordinal only. An optional month constrains the result.
pub fn resolve(f: Fields, month: Option<u32>) -> Result<u32, Error> {
    let year = f.year.ok_or(Error::Missing)?;
    let ordinal = f.ordinal.ok_or(Error::Missing)?;
    let months = lengths(year);
    let common = u32::from(months[1] == 28);
    if !(-262143..=262142).contains(&year) || !(1..=366 - common).contains(&ordinal) {
        return Err(Error::Range);
    }
    if let Some(want) = month {
        let mut end = 0;
        let actual = months
            .iter()
            .position(|len| {
                end += len;
                end >= ordinal
            })
            .unwrap() as u32
            + 1;
        if actual != want {
            return Err(Error::Conflict);
        }
    }
    let y = year - 1;
    let prior_days = y * 365 + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400);
    let flags = (common << 3) | (1 + (prior_days - 2).rem_euclid(7) as u32);
    Ok(((year as u32) << 13) | (ordinal << 4) | flags)
}

pub fn convert(
    f: Fields,
    month: Option<u32>,
    epoch: Option<i64>,
    offset: i32,
) -> Result<Stamp, Error> {
    parsed_stamp::convert(f, epoch, offset, |v| resolve(v, month))
}
