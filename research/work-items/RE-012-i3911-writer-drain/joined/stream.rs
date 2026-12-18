pub type Stamp = chrono::NaiveDateTime;
use chrono::NaiveDate;
use node115_base::liner_date::{Day, Hour};

pub struct Liner {
    pub stream: Option<Writer>,
    pub dir: String,
    pub guard: (String, [usize; 3]),
    pub day: NaiveDate,
    pub last: Stamp,
    pub hour: Option<u8>,
    pub extra: u8,
}
#[repr(C)]
pub struct Writer(pub inner::Liner, pub node115_base::cadence::FlushGate);
pub static ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

// Same paths and rollback rule as node115_base::daily_liner.
#[inline(never)]
pub fn rotate(l: &Liner, t: &Stamp) -> Option<(NaiveDate, Option<u8>, String)> {
    let day = t.date();
    if let Some(prev) = l.hour {
        let hour = node115_base::time::calendar_hour(t);
        if hour == prev && day == l.day {
            return None;
        }
        Some((day, Some(hour), hourly(Day(day), Hour(hour), &l.dir)))
    } else if day == l.day {
        None
    } else {
        Some((day, None, daily(Day(day), &l.dir)))
    }
}
#[inline(never)]
pub fn open(path: String) -> Writer {
    node115_base::record_writer::ensure_dirs(&path).unwrap();
    let gate = node115_base::cadence::FlushGate::configured();
    Writer(inner::Liner::new(path), gate)
}

fn daily(day: Day, dir: &str) -> String {
    format!("{dir}/{day}")
}
fn hourly(day: Day, hour: Hour, dir: &str) -> String {
    format!("{dir}/hourly/{day}/{hour}")
}
