#![no_std]
use civil_stamp::Civil;
use epoch_fallback::{Error, Fields};
use split_stamp::Split;
use stamp_writer::Stamp;

#[derive(Clone, Copy, Default, Debug)]
pub struct Iso {
    pub year: Option<i32>,
    pub parts: Split,
    pub week: Option<u32>,
}

fn days(year: i32) -> i32 {
    if ordinal_stamp::lengths(year)[1] == 29 {
        366
    } else {
        365
    }
}

// Monday of the week containing Jan 4, as a signed ordinal.
fn first(year: i32) -> i32 {
    let y = year.rem_euclid(400) - 1;
    let prior = 365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400);
    4 - (prior + 3).rem_euclid(7)
}

fn normalize(mut year: i32, mut ordinal: i32) -> (i32, i32) {
    if ordinal < 1 {
        year -= 1;
        ordinal += days(year);
    } else if ordinal > days(year) {
        ordinal -= days(year);
        year += 1;
    }
    (year, ordinal)
}

fn construct(year: i32, week: u32, weekday: u8) -> Result<u32, Error> {
    let start = first(year);
    let span = days(year) + first(year.rem_euclid(400) + 1) - start;
    if !(1..=(span / 7) as u32).contains(&week) || weekday > 6 {
        return Err(Error::Range);
    }
    let (y, o) = normalize(year, start + 7 * (week as i32 - 1) + i32::from(weekday));
    ordinal_stamp::resolve(
        Fields {
            year: Some(y),
            ordinal: Some(o as u32),
            ..Fields::default()
        },
        None,
    )
}

fn constrain(full: Option<i32>, parts: Split, actual: i32) -> Result<(), Error> {
    if full.is_some_and(|v| v != actual) {
        return Err(Error::Conflict);
    }
    parts.resolve(Some(actual)).map(|_| ())
}

impl Iso {
    /// Sunday/Monday week-number fields absent. Civil weekday is Monday=0..Sunday=6.
    pub fn date(self, calendar: Split, civil: Civil, f: Fields) -> Result<u32, Error> {
        let year = calendar.resolve(f.year)?;
        let iso = self.parts.resolve(self.year)?;
        if year.is_some() && (f.ordinal.is_some() || (civil.month.is_some() && civil.day.is_some()))
        {
            let date = civil.date(Fields { year, ..f })?;
            let ordinal = ((date >> 4) & 511) as i32;
            let weekday = (ordinal + (date & 7) as i32) % 7;
            // The Thursday determines both the ISO year and its week number.
            let (y, thursday) = normalize((date as i32) >> 13, ordinal + 3 - weekday);
            constrain(self.year, self.parts, y)?;
            if self
                .week
                .is_some_and(|w| w != ((thursday - 1) / 7 + 1) as u32)
            {
                return Err(Error::Conflict);
            }
            return Ok(date);
        }
        let date = construct(
            iso.ok_or(Error::Missing)?,
            self.week.ok_or(Error::Missing)?,
            civil.weekday.ok_or(Error::Missing)?,
        )?;
        let actual = (date as i32) >> 13;
        constrain(f.year, calendar, actual)?;
        let ordinal = (date >> 4) & 511;
        if f.ordinal.is_some_and(|v| v != ordinal) {
            return Err(Error::Conflict);
        }
        // The ISO constructor already returned a valid date. Any invalid
        // redundant month/day here is a contradiction (0x1627934).
        civil
            .date(Fields {
                year: Some(actual),
                ordinal: Some(ordinal),
                ..f
            })
            .map_err(|_| Error::Conflict)
    }

    pub fn convert(
        self,
        calendar: Split,
        civil: Civil,
        f: Fields,
        epoch: Option<i64>,
        offset: i32,
    ) -> Result<Stamp, Error> {
        parsed_stamp::convert(f, epoch, offset, |v| self.date(calendar, civil, v))
    }
}
