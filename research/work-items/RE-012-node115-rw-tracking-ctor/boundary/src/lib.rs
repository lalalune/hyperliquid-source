//! Link-time stand-ins for callees outside the compared constructor. Only
//! their call boundary and value layout matter for the comparison.
use std::num::NonZeroI32;

/// Layout of chrono NaiveDateTime: date word with a niche, seconds, fraction.
#[derive(Clone, Copy, Debug)]
pub struct Stamp {
    pub date: NonZeroI32,
    pub time: Time,
}

/// Layout of chrono NaiveTime.
#[derive(Clone, Copy, Debug)]
pub struct Time {
    pub secs: u32,
    pub frac: u32,
}

/// 0xb0-byte layout stand-in for node115-base DailyLiner (0x1546700 result).
/// The directory string, the registration/writer/date words and the optional
/// hour byte, as in DailyLiner. The string capacity holds the largest niche.
pub struct Liner {
    pub directory: String,
    pub words: [u64; 18],
    pub hour: Option<u8>,
    pub extra_flush: u8,
}

impl Drop for Liner {
    fn drop(&mut self) {
        std::hint::black_box(&mut self.words);
    }
}

#[inline(never)]
pub fn utc_now() -> Stamp {
    std::hint::black_box(Stamp {
        date: NonZeroI32::MIN,
        time: Time { secs: 1, frac: 2 },
    })
}

#[inline(never)]
pub fn start(name: &str) -> Liner {
    Liner {
        directory: name.to_owned(),
        words: std::hint::black_box([name.len() as u64; 18]),
        hour: None,
        extra_flush: 0,
    }
}

#[inline(never)]
pub fn keep<T>(value: T) {
    std::hint::black_box(&value);
    std::mem::forget(value);
}

#[inline(never)]
pub fn due(previous: Stamp, interval: f64, now: &Stamp) -> bool {
    std::hint::black_box((previous, interval, now)).1 > 0.0
}
