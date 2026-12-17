//! node #115: two Debug forwarders. MIT. Built by build.sh; nothing here is executed by the evidence.
use chrono::NaiveDate;
use std::hint::black_box;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Order side. The variant names are the strings the target writes.
#[derive(Debug, Clone, Copy)]
pub enum Side {
    Bid,
    Ask,
}

/// Formats through `<&Side as Debug>::fmt`.
#[inline(never)]
pub fn side_debug(side: &Side) -> String {
    format!("{:?}", side)
}

/// Formats through `<&&&NaiveDate as Debug>::fmt`.
#[inline(never)]
pub fn date_debug(date: &&&NaiveDate) -> String {
    format!("{:?}", date)
}

fn main() {
    let d = NaiveDate::from_ymd_opt(2024, 1, 2).unwrap();
    black_box(side_debug(black_box(&Side::Ask)));
    black_box(side_debug(black_box(&Side::Bid)));
    black_box(date_debug(black_box(&&&d)));
}
