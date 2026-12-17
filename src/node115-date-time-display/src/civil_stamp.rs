#![no_std]
use epoch_fallback::{Error, Fields};
use ordinal_stamp::{lengths, resolve};
use stamp_writer::Stamp;

#[derive(Debug, Clone, Copy, Default)]
pub struct Civil {
    pub month: Option<u32>,
    pub day: Option<u32>,
    /// Monday = 0 through Sunday = 6.
    pub weekday: Option<u8>,
}

impl Civil {
    /// Calendar month and day take precedence over a supplied ordinal.
    pub fn date(self, mut f: Fields) -> Result<u32, Error> {
        let year = f.year.ok_or(Error::Missing)?;
        let months = lengths(year);
        let packed = if let (Some(m), Some(d)) = (self.month, self.day) {
            if !(1..=12).contains(&m) || !(1..=months[m as usize - 1]).contains(&d) {
                return Err(Error::Range);
            }
            let ordinal = months[..m as usize - 1].iter().sum::<u32>() + d;
            let supplied = f.ordinal.replace(ordinal);
            let date = resolve(f, None)?;
            if supplied.is_some_and(|o| o != ordinal) {
                return Err(Error::Conflict);
            }
            date
        } else {
            let date = resolve(f, self.month)?;
            if let Some(day) = self.day {
                let mut actual = (date >> 4) & 511;
                for len in months {
                    if actual <= len {
                        break;
                    }
                    actual -= len;
                }
                if actual != day {
                    return Err(Error::Conflict);
                }
            }
            date
        };
        let weekday = (((packed >> 4) & 511) + (packed & 7)) % 7;
        if self.weekday.is_some_and(|w| u32::from(w) != weekday) {
            return Err(Error::Conflict);
        }
        Ok(packed)
    }

    pub fn convert(self, f: Fields, epoch: Option<i64>, offset: i32) -> Result<Stamp, Error> {
        parsed_stamp::convert(f, epoch, offset, |v| self.date(v))
    }
}
