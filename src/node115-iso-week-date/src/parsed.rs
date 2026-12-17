//! ISO fallback at 0x16278e2, after year resolution and date-source selection.
use node115_iso_week_date::{Date, Weekday, from_iso_week};

/// Optional constraints on the resulting civil date. Week numbers start at
/// zero until the first Sunday or Monday of the calendar year respectively.
#[derive(Clone, Copy, Debug, Default)]
pub struct CalendarChecks {
    pub year: Option<i32>,
    pub century: Option<u32>,
    pub year_in_century: Option<u32>,
    pub month: Option<u32>,
    pub day: Option<u32>,
    pub ordinal: Option<u32>,
    pub sunday_week: Option<u32>,
    pub monday_week: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IsoDateError {
    Missing,
    OutOfRange,
    Conflict,
    YearOverflow,
}

/// Resolve only the already-selected ISO branch. An absent year, week or
/// weekday takes precedence over constructor errors and redundant fields.
pub fn resolve_iso_date(
    year: Option<i32>,
    week: Option<u32>,
    weekday: Option<Weekday>,
    checks: CalendarChecks,
) -> Result<Date, IsoDateError> {
    let (Some(year), Some(week), Some(weekday)) = (year, week, weekday) else {
        return Err(IsoDateError::Missing);
    };
    let date = from_iso_week(year, week, weekday)
        .map_err(|_| IsoDateError::YearOverflow)?
        .ok_or(IsoDateError::OutOfRange)?;
    if !checks.matches(date, weekday) {
        return Err(IsoDateError::Conflict);
    }
    Ok(date)
}

impl CalendarChecks {
    fn matches(self, date: Date, weekday: Weekday) -> bool {
        if self.year.is_some_and(|y| y != date.year) {
            return false;
        }
        // Neither split year field is permitted for a negative civil year.
        if self
            .century
            .is_some_and(|c| date.year < 0 || date.year as u32 / 100 != c)
            || self
                .year_in_century
                .is_some_and(|y| date.year < 0 || date.year as u32 % 100 != y)
        {
            return false;
        }
        let ordinal = u32::from(date.ordinal);
        if self.month.is_some() || self.day.is_some() {
            let february = if date.flags & 8 == 0 { 29 } else { 28 };
            let mut day = ordinal;
            let mut month = 1;
            for length in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30] {
                if day <= length {
                    break;
                }
                day -= length;
                month += 1;
            }
            if self.month.is_some_and(|m| m != month) || self.day.is_some_and(|d| d != day) {
                return false;
            }
        }
        let monday_index = weekday as u32;
        let sunday_index = (monday_index + 1) % 7;
        self.ordinal.is_none_or(|o| o == ordinal)
            && self
                .sunday_week
                .is_none_or(|w| w == (ordinal + 6 - sunday_index) / 7)
            && self
                .monday_week
                .is_none_or(|w| w == (ordinal + 6 - monday_index) / 7)
    }
}
