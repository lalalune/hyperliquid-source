#![forbid(unsafe_code)]
//! Types of two functions called by the vote_global executors of node #115. Names are descriptive; numbers and offsets are observed.
use std::hint::black_box;

#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Text0(String) = 0,
    Text1(u64, String),
    Text2(String, u64),
    Text3(String, String),
    Text4(u64, u64, String),
    Text5(String, u32, String),
    Text6(u64, String, String),
    Text7(String, String, String),
    LeverageTooHigh = 0x46,
    OnlyIsolated = 0x47,
    OtherMode = 0x48,
    CrossMargin = 0x49,
    IsolatedMargin = 0x4a,
    TableMargin(String) = 0x52,
    TierLeverage(u32) = 0x53,
    UnknownAsset(u64) = 0x64,
    BadSize = 0xad,
    NotANumber = 0xaf,
    ReservedToken = 0xfa,
    OutOfRange = 0x154,
    Inconsistent = 0x155,
    NoDex = 0x156,
    TooLong = 0x158,
    Nested(Nested) = 416,
    Wide([u128; 6]) = 417,
}

#[derive(Debug)]
pub struct Nested(pub Box<u64>);
impl Drop for Nested {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Clock {
    pub date: i32,
    pub seconds: u32,
    pub nanos: u32,
}
impl Clock {
    fn days(self) -> i32 {
        let mut year = (self.date >> 13) - 1;
        let mut days = 0;
        if year < 0 {
            let excess = 1 + (-year) / 400;
            year += excess * 400;
            days -= excess * 146_097;
        }
        let century = year / 100;
        days += ((year * 1461) >> 2) - century + (century >> 2);
        days + ((self.date as u32 >> 4) & 0x1ff) as i32
    }
    #[inline]
    fn subsec_millis(self) -> u32 {
        self.nanos / 1_000_000
    }
    #[inline]
    fn timestamp(self) -> i64 {
        (self.days() as i64 - 719_163) * 86_400 + self.seconds as i64
    }
    #[inline]
    fn timestamp_millis(self) -> i64 {
        let ms = self.subsec_millis();
        let as_ms = self.timestamp() * 1000;
        as_ms + ms as i64
    }
    #[inline]
    pub fn millis(self) -> u64 {
        self.timestamp_millis().max(0) as u64
    }
}
#[derive(Clone)]
#[repr(C)]
pub struct GasAuction {
    pub end_gas: Option<u64>,
    pub duration: u64,
    pub bucket: u64,
    pub ratio: u64,
    pub start: u64,
    pub token: u64,
    pub min_gas: u64,
}
pub fn gas_auction(now: &Clock, secs: u64, initial: Option<u64>, token: u64, ratio: u64, min_gas: u64) -> Result<GasAuction, Error> {
    let start = initial.unwrap_or(min_gas);
    if start < min_gas {
        return Err(Error::Inconsistent);
    }
    let ms = secs.min(172_800) * 1000;
    let duration = if ms == 0 { 111_600_000 } else { ms };
    let year = 31_536_000_000u64.checked_div(duration).unwrap_or_default();
    let bucket = year.max(now.millis().checked_div(duration).unwrap_or_default());
    let ratio = if ratio == 0 { 2 } else { ratio };
    Ok(GasAuction { end_gas: None, duration, bucket, ratio, start, token, min_gas })
}

/// Keeps generic callees out of line.
pub fn keep<T: Copy>(value: T) {
    black_box(value);
    black_box(value);
}
