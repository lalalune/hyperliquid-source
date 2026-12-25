//! node 115 0x1547310: is the node still within 180 seconds of its first clock read.
use node115_base::time::{NaiveDateTime, Sample, utc_now};
use std::sync::LazyLock;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// First UTC read, forced on first use (initial function 0x1567a40).
static STARTED: LazyLock<NaiveDateTime> = LazyLock::new(utc_now);

/// The current time is read before the start time is forced; the plain NaiveDateTime order is used.
#[cfg(not(feature = "ord"))]
pub fn in_start_grace() -> bool {
    utc_now() < (Sample(*STARTED) + 180.0).0
}

/// Control: the same predicate through the Ord of Sample.
#[cfg(feature = "ord")]
pub fn in_start_grace() -> bool {
    Sample(utc_now()) < Sample(*STARTED) + 180.0
}

fn main() {
    std::hint::black_box(in_start_grace as fn() -> bool);
    println!("{}", in_start_grace());
}
