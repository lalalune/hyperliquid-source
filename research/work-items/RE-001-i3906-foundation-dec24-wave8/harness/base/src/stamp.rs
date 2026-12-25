//! Unique millisecond timestamps.
use chrono::Utc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::LazyLock;

static LAST: LazyLock<AtomicU64> = LazyLock::new(|| AtomicU64::new(now()));

fn now() -> u64 {
    Utc::now().naive_utc().and_utc().timestamp_millis().max(0) as u64
}

fn add(a: u64, b: u64) -> u64 {
    let (sum, over) = a.overflowing_add(b);
    if over { a.saturating_add(b) } else { sum }
}

/// The next timestamp. It follows the clock when it is more than five minutes behind.
#[inline(never)]
pub fn next() -> u64 {
    let next = LAST.fetch_add(1, SeqCst);
    let now = now();
    if add(next, 300_000) < now {
        LAST.fetch_max(now, SeqCst);
        return LAST.fetch_add(1, SeqCst);
    }
    next
}
