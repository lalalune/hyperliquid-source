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
/// 0xb0-byte stand-in for node115-base DailyLiner (0x1546700 result), with
/// its drop shape: optional record writer, directory string, registration
/// guard, dates and the optional hour byte. Declaration order follows
/// DailyLiner (writer dropped before the directory and the registration).
pub struct Liner {
    pub stream: Option<Writer>,
    pub directory: String,
    pub registration: Registration,
    pub dates: [u32; 4],
    pub hour: Option<u8>,
    pub extra_flush: u8,
}

/// Record writer stand-in: buffer plus file state.
pub struct Writer {
    pub buffer: Vec<u8>,
    pub file: [u64; 7],
}

impl Drop for Writer {
    fn drop(&mut self) {
        flush(&mut self.buffer);
    }
}

/// Name registration guard stand-in: the registered name and its slot.
pub struct Registration {
    pub name: String,
    pub slot: [u64; 3],
}

impl Drop for Registration {
    #[inline(never)]
    fn drop(&mut self) {
        release(&mut self.slot);
    }
}

#[inline(never)]
pub fn flush(buffer: &mut Vec<u8>) {
    std::hint::black_box(buffer);
}

#[inline(never)]
pub fn release(name: &mut [u64; 3]) {
    std::hint::black_box(name);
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
        stream: None,
        directory: name.to_owned(),
        registration: Registration {
            name: name.to_owned(),
            slot: std::hint::black_box([0; 3]),
        },
        dates: std::hint::black_box([0; 4]),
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
