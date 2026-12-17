#![no_std]
use civil_stamp::Civil;
use epoch_fallback::{Error, Fields};
use iso_stamp::Iso;
use split_stamp::Split;
use stamp_writer::Stamp;

#[derive(Clone, Copy, Debug, Default)]
pub struct Weeks {
    pub sunday: Option<u32>,
    pub monday: Option<u32>,
    pub iso: Iso,
}

// Week one starts at the first occurrence of start in the calendar year.
// A legal week number can still put the requested day outside that year.
fn ordinal(year: i32, week: u32, weekday: u8, start: i32) -> Result<u32, Error> {
    if week > 53 || !(-262143..=262142).contains(&year) {
        return Err(Error::Range);
    }
    let y = year - 1;
    let jan = (365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400)).rem_euclid(7);
    let day = 1
        + (start - jan).rem_euclid(7)
        + 7 * (week as i32 - 1)
        + (i32::from(weekday) - start).rem_euclid(7);
    if day < 1 || day as u32 > ordinal_stamp::lengths(year).iter().sum() {
        return Err(Error::Conflict);
    }
    Ok(day as u32)
}

impl Weeks {
    /// Weekdays are Monday=0 through Sunday=6. Calendar and ordinal
    /// constructors outrank both week fields, which in turn outrank ISO.
    pub fn date(self, calendar: Split, civil: Civil, mut f: Fields) -> Result<u32, Error> {
        let year = calendar.resolve(f.year)?;
        self.iso.parts.resolve(self.iso.year)?;
        let chosen = self.sunday.map(|w| (w, 6)).or(self.monday.map(|w| (w, 0)));
        if f.ordinal.is_none() && (civil.month.is_none() || civil.day.is_none()) {
            if let (Some(y), Some(wd), Some((w, start))) = (year, civil.weekday, chosen) {
                f.ordinal = Some(ordinal(y, w, wd, start)?);
            }
        }
        let date = self.iso.date(calendar, civil, f)?;
        let day = (date >> 4) & 511;
        let weekday = (day + (date & 7)) % 7;
        if self
            .sunday
            .is_some_and(|w| w != (day + 6 - (weekday + 1) % 7) / 7)
            || self.monday.is_some_and(|w| w != (day + 6 - weekday) / 7)
        {
            return Err(Error::Conflict);
        }
        Ok(date)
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
