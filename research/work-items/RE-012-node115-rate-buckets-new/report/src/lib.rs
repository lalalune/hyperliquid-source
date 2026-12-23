//! Out-of-line node pieces that 0x4784130 reaches through the GOT. They live in
//! another crate as in #115 (GOT slots 0x64e0f98, 0x64e0fa0 and the static
//! behind 0x64e0918). Their bodies are boundary stand-ins and are not compared.
use node115_base::daily_liner::DailyLiner;
use node115_base::time::{NaiveDateTime, utc_now};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;

/// The 0x50-byte value of the lazy static at 0x64f06c0 (its once at +0x50). Only the home
/// string at +0x18 is read by 0x4784130; the other words are unresolved.
#[repr(C)]
pub struct Settings {
    pub head: [u64; 3],
    pub home: String,
    pub tail: [u64; 4],
}

pub static SETTINGS: LazyLock<Settings> = LazyLock::new(load);

#[inline(never)]
pub fn load() -> Settings {
    black_box(Settings { head: [0; 3], home: String::new(), tail: [0; 4] })
}

/// 0x1546700 takes only the stream name; the home, clock and random word
/// are resolved inside the node function.
#[inline(never)]
pub fn open_liner(name: &str) -> DailyLiner {
    let home = &SETTINGS.home;
    DailyLiner::open(home, name, utc_now, || black_box(0))
}

/// 0x1546000 takes the liner by value and reads the clock itself.
#[inline(never)]
pub fn into_hourly(liner: DailyLiner) -> DailyLiner {
    let now: NaiveDateTime = utc_now();
    liner.into_hourly(&now)
}

/// The bucket interval in milliseconds and the current bucket index. The
/// interval is nonzero (no zero check before the division at 0x4784437).
pub struct Window {
    pub bucket_millis: NonZeroU64,
    pub last_bucket: u64,
}

impl Window {
    /// The constructor caps the interval before converting to milliseconds.
    pub fn new(seconds: NonZeroU64) -> Self {
        let bucket_millis = seconds.min(NonZeroU64::new(0x2a300).unwrap());
        let bucket_millis = bucket_millis.checked_mul(NonZeroU64::new(1_000).unwrap()).unwrap();
        Window { bucket_millis, last_bucket: 0x757b12c00 / bucket_millis }
    }
}
