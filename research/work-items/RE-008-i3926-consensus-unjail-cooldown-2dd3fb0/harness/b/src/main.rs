#![forbid(unsafe_code)]
use chrono::{NaiveDate, NaiveTime, TimeDelta};
use cons_unjail::{eval_unjail_predicate, Address, ValidatorJailState};
use cons_unjail_ext::{duration_from_seconds, Sample};
use std::hint::black_box;
use std::time::Duration;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    black_box(eval_unjail_predicate as for<'a> fn(&'a ValidatorJailState, &'a Sample, &Address) -> bool);
    black_box(duration_from_seconds as fn(f64) -> Duration);
    black_box(NaiveTime::overflowing_add_signed as fn(&NaiveTime, TimeDelta) -> (NaiveTime, i64));
    black_box(NaiveDate::checked_add_days as fn(NaiveDate, chrono::Days) -> Option<NaiveDate>);
}
