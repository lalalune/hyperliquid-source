#[path = "src/node115-base/src/liner.rs"]
mod liner;
pub use node115_base::{latency_ema_projection, liner_date, registration, time, time_producer};
use std::{
    fs::File,
    io::{BufWriter, Error, Write},
    ptr::drop_in_place,
};
#[path = "src/node115-base/src/build_mode.rs"]
mod build_mode;
#[path = "src/node115-base/src/cadence.rs"]
mod cadence;
#[path = "src/node115-base/src/daily_liner.rs"]
mod daily_liner;
#[path = "src/node115-base/src/record_writer.rs"]
mod record_writer;
fn main() {
    black_box(drop_in_place::<daily_liner::DailyLiner> as *const ());
    black_box(drop_in_place::<registration::Registration> as *const ());
    black_box(drop_in_place::<record_writer::RecordWriter> as *const ());
    black_box(drop_in_place::<Error> as *const ());
    black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
    black_box(liner::Liner::writer as *const ());
    black_box(BufWriter::<File>::flush as *const ());
}
