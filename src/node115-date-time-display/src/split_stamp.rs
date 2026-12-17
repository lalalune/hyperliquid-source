#![no_std]
use civil_stamp::Civil;
use epoch_fallback::{Error, Fields};
use stamp_writer::Stamp;

#[derive(Clone, Copy, Default, Debug)]
pub struct Split {
    pub century: Option<i32>,
    pub suffix: Option<i32>,
}

impl Split {
    /// Both year groups use this rule before selecting a date constructor.
    pub fn resolve(self, year: Option<i32>) -> Result<Option<i32>, Error> {
        if self.suffix.is_some_and(|n| !(0..100).contains(&n)) {
            return Err(Error::Range);
        }
        if let Some(y) = year {
            if (y < 0 && (self.century.is_some() || self.suffix.is_some()))
                || self.century.is_some_and(|c| c != y / 100)
                || self.suffix.is_some_and(|s| s != y % 100)
            {
                return Err(Error::Conflict);
            }
            return Ok(year);
        }
        match (self.century, self.suffix) {
            (None, None) => Ok(None),
            (Some(_), None) => Err(Error::Missing),
            (None, Some(s)) => Ok(Some(if s < 70 { 2000 + s } else { 1900 + s })),
            (Some(c), Some(_)) if c < 0 => Err(Error::Conflict),
            (Some(c), Some(s)) => c
                .checked_mul(100)
                .and_then(|base| base.checked_add(s))
                .map(Some)
                .ok_or(Error::Range),
        }
    }

    /// Keep the inferred century local to each pass. An epoch can provide
    /// an explicit year outside the pivot window on retry.
    pub fn convert(
        self,
        civil: Civil,
        fields: Fields,
        epoch: Option<i64>,
        offset: i32,
    ) -> Result<Stamp, Error> {
        parsed_stamp::convert(fields, epoch, offset, |mut f| {
            f.year = self.resolve(f.year)?;
            civil.date(f)
        })
    }
}
