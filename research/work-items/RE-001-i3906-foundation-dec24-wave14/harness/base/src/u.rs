//! Stand-ins for the start time and the address lookup 0x1562670.
use chrono::{DateTime, Utc};
use std::sync::LazyLock;
pub(crate) static START: LazyLock<DateTime<Utc>> = LazyLock::new(Utc::now);
#[inline(never)]
pub fn addresses() -> (String, String) { std::hint::black_box((String::new(), String::new())) }

#[inline(never)]
pub fn in_grace() -> bool { std::hint::black_box(&*START); std::hint::black_box(false) }
thread_local! { pub static BACKGROUND: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
pub(crate) static PAUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(crate) static BUILD_MODE: LazyLock<String> = LazyLock::new(|| std::hint::black_box(String::new()));
