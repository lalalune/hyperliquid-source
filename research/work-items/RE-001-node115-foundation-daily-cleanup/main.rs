#![allow(dead_code)]
use node115_base::{build_mode, registration, time};
#[path = "../../../src/node115-base/src/cadence.rs"]
mod cadence;
#[path = "../../../src/node115-base/src/daily_liner.rs"]
mod daily_liner;
mod liner;
#[path = "../../../src/node115-base/src/liner_date.rs"]
mod liner_date;
#[path = "../../../src/node115-base/src/record_writer.rs"]
mod record_writer;
use std::{
    fs::File,
    hint::black_box,
    io::{BufWriter, Error, Write},
    ptr::drop_in_place,
};
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(drop_in_place::<daily_liner::DailyLiner> as *const ());
    black_box(drop_in_place::<registration::Registration> as *const ());
    black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
    black_box(drop_in_place::<Error> as *const ());
    black_box(liner::Liner::writer as *const ());
    black_box(BufWriter::<File>::flush as *const ());
}
