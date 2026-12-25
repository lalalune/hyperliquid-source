#![forbid(unsafe_code)]
//! Compile-only reconstruction of the daily stream constructor at 0x1546700.
use backend::Registration;
use chrono::{DateTime, NaiveDate, Utc};
use global_constants::STATIC_CONFIG;
use node115_base::{liner_date::Day, record_writer::RecordWriter};

// The registration crate supplies the process allocator.
// Field order controls writer cleanup before the directory and registration.

#[allow(dead_code)]
struct DailyLiner {
    stream: Option<RecordWriter>,
    directory: String,
    registration: Registration,
    date: NaiveDate,
    last_time: DateTime<Utc>,
    hour: Option<u8>,
    extra_flush: u8,
}

impl DailyLiner {
    #[inline]
    fn open(name: &str) -> Self {
        let now = Utc::now();
        if name.ends_with('/') || name.starts_with('/') {
            panic!("{name}");
        }
        let date = now.naive_utc().date();
        let registration = backend::retry(
            "daily_liner",
            &format!("{}/data/{name}", STATIC_CONFIG.cham_dir),
        );
        let stream = Some(RecordWriter::open(daily(Day(date), registration.name())));
        let directory = registration.name().to_owned();
        let last_time = Utc::now();
        Self {
            registration,
            stream,
            directory,
            date,
            last_time,
            hour: None,
            extra_flush: 0,
        }
    }
}

fn daily(day: Day, dir: &str) -> String {
    format!("{dir}/{day}")
}

#[inline(never)]
fn open_daily(name: &str) -> DailyLiner {
    DailyLiner::open(name)
}

fn main() {
    use std::{
        fs::File,
        hint::black_box,
        io::{BufWriter, Error, Write},
        ptr::drop_in_place,
    };

    black_box(drop_in_place::<RecordWriter> as *const ());
    black_box(BufWriter::<File>::flush as fn(&mut BufWriter<File>) -> _);
    black_box(drop_in_place::<Error> as *const ());
    black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
    black_box(open_daily as *const ());
}
