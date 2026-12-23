#![forbid(unsafe_code)]
//! Compile-only reconstruction of the hourly switch at 0x1546000.
use backend::Registration;
use calendar::remove_file_if_exists;
use chrono::{DateTime, NaiveDate, Utc};
use node115_base::{daily_liner::is_file, liner_date::Hour};
use node115_base::{liner_date::Day, record_writer::RecordWriter};
use std::fs;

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

fn daily(day: Day, dir: &str) -> String {
    format!("{dir}/{day}")
}

fn hourly(day: Day, hour: Hour, dir: &str) -> String {
    format!("{dir}/hourly/{day}/{hour}")
}

impl DailyLiner {
    /// Replace the current daily stream with one for the UTC hour.
    ///
    /// The previous day can be stale at midnight. Both paths use the
    /// date sampled here. The file check follows writer replacement,
    /// so the old stream has already had its chance to flush.
    ///
    /// A missing file or an unsuccessful metadata lookup skips removal.
    /// An error returned by removal reaches the unwrap at line 58.
    /// This probe is compiled for inspection and is never executed.
    #[inline(never)]
    fn into_hourly(mut self) -> Self {
        let now = &Utc::now();
        let date = now.naive_utc().date();
        let hour = calendar::calendar_hour(now);
        self.date = date;
        self.hour = Some(hour);
        let previous_path = daily(Day(date), &self.directory);
        self.stream = Some(RecordWriter::open(hourly(
            Day(date),
            Hour(hour),
            &self.directory,
        )));
        if is_file(&previous_path)
            && fs::metadata(&previous_path).map_or_else(|_| false, |m| m.len() == 0)
        {
            remove_file_if_exists(&previous_path).unwrap();
        }
        self
    }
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
    black_box(calendar::error_drop());
    black_box(DailyLiner::into_hourly as *const ());
}
