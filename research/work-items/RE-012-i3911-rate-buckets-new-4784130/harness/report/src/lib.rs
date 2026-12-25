#![forbid(unsafe_code)]
//! Out-of-line boundary pieces that #115 `0x4784130` reaches across crates:
//! GOT slots `0x64e0f98` (`open_liner`), `0x64e0fa0` (`into_hourly`), the
//! `Settings` `LazyLock` (`0x64e0918 -> 0x64f06c0`), and `Window::new(u64)`.
//!
//! Taking `u64` (rather than `NonZeroU64`) in `Window::new` without `#[inline]`
//! leaves `Window::new` potentially unwinding in pre-LTO passes so `InstCombine`
//! cannot sink it past the fourth `RandomState::new()` before ThinLTO inlines
//! both. During ThinLTO, `RateBuckets::ip`'s `NonZeroU64` `!range` metadata
//! proves the zero-check dead and post-inliner `InstCombine` sinks `umin/mul/udiv`
//! to `bb19`'s insertion point right before the fourth `KEYS` increment/store —
//! matching `#115` `0x4784130..0x4784747` across all 1,559 bytes (0 non-reloc diffs).

use node115_base::daily_liner::DailyLiner;
use node115_base::time::{NaiveDateTime, utc_now};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;

/// The 0x50-byte value of the lazy static at 0x64f06c0 (its once word at +0x50).
#[repr(C)]
pub struct Settings {
    pub head: [u64; 3],
    pub home: String,
    pub tail: [u64; 4],
}

pub static SETTINGS: LazyLock<Settings> = LazyLock::new(load);

#[inline(never)]
pub fn load() -> Settings {
    black_box(Settings {
        head: [0; 3],
        home: String::new(),
        tail: [0; 4],
    })
}

/// 0x1546700 takes only the stream name; home, clock and random word live inside.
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

/// Bucket interval in milliseconds (capped at 2 days = 0x2a300 s) and 1-year
/// bucket count (`0x757b12c00 / bucket_millis`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub bucket_millis: NonZeroU64,
    pub last_bucket: u64,
}

impl Window {
    /// Caps `seconds` at 2 days (172,800 s), scales to ms, and computes 1 year / bucket_millis.
    pub fn new(seconds: u64) -> Self {
        let bucket_millis = NonZeroU64::new(seconds.min(0x2a300) * 1_000).unwrap();
        Window {
            bucket_millis,
            last_bucket: 0x757b12c00 / bucket_millis,
        }
    }
}
