//! RE-009 #3910. Retain the real UTC and standard-library clock paths for static comparison.
#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(chrono::Utc::now as fn() -> chrono::DateTime<chrono::Utc>);
    black_box(std::time::SystemTime::now as fn() -> std::time::SystemTime);
    black_box(std::time::Instant::now as fn() -> std::time::Instant);
    let _ = black_box(chrono::DateTime::parse_from_rfc3339(black_box("")));
    black_box(chrono::Utc::now().to_rfc3339());
    black_box(chrono::Utc.to_string());
}
