#![no_std]

use stamp_writer::Stamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Error {
    Range = 0,
    Conflict = 1,
    Missing = 2,
}

#[derive(Default, Clone, Copy, Debug)]
pub struct Fields {
    pub year: Option<i32>,
    pub ordinal: Option<u32>,
    pub half: Option<u32>,
    pub hour: Option<u32>,
    pub minute: Option<u32>,
    pub second: Option<u32>,
    pub nanos: Option<u32>,
}

fn reconcile<T: Eq>(field: &mut Option<T>, value: T) -> Result<(), Error> {
    if field.as_ref().is_some_and(|prior| *prior != value) {
        return Err(Error::Conflict);
    }
    *field = Some(value);
    Ok(())
}

/// Enter at #115 0x1627fba after the caller's error checks. Preserve
/// explicit second 60 and fractional fields for the later clock conversion.
pub fn fill(mut fields: Fields, epoch: i64, offset: i32) -> Result<Fields, Error> {
    let local = epoch.checked_add(i64::from(offset)).ok_or(Error::Range)?;
    let ce = i32::try_from(local.div_euclid(86400) + 719163).map_err(|_| Error::Range)?;
    let date = node115_daycount_date::node115_date_from_ce_days(ce);
    if date == 0 {
        return Err(Error::Range);
    }
    let seconds = local.rem_euclid(86400) as u32;
    let stamp = Stamp {
        date,
        clock: [seconds, 0],
    };
    let mut previous = Stamp {
        date: 0,
        clock: [0; 2],
    };
    let chosen = match (fields.second, seconds % 60) {
        (Some(60), 0) => {
            stamp_subtract::subtract(&mut previous, &stamp, 1, 0);
            assert!(previous.date != 0, "`NaiveDateTime - TimeDelta` overflowed");
            previous
        }
        (Some(60), 59) => stamp,
        (_, second) => {
            reconcile(&mut fields.second, second)?;
            stamp
        }
    };
    let hour = chosen.clock[0] / 3600;
    reconcile(&mut fields.year, (chosen.date as i32) >> 13)?;
    reconcile(&mut fields.ordinal, (chosen.date >> 4) & 511)?;
    reconcile(&mut fields.half, hour / 12)?;
    reconcile(&mut fields.hour, hour % 12)?;
    reconcile(&mut fields.minute, chosen.clock[0] / 60 % 60)?;
    Ok(fields)
}
