#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

/// Current UTC time in milliseconds, clamped at zero, read through NaiveDateTime.
fn now_ms() -> u64 {
    chrono::Utc::now().naive_utc().and_utc().timestamp_millis().max(0) as u64
}

/// Millisecond counter seeded on first use; the initializer is the fn() -> AtomicU64 stored in the LazyLock.
static NEXT: LazyLock<AtomicU64> = LazyLock::new(|| AtomicU64::new(now_ms()));

fn main() {
    println!("{}", NEXT.fetch_add(1, Ordering::SeqCst));
}
