//! Daily and hourly record streams: 0x1546700 and 0x1546000, whose panics are at lines 27 and 58.
use backend::Registration;
use calendar::remove_file_if_exists;
use chrono::{DateTime, NaiveDate, Utc};
use global_constants::STATIC_CONFIG;
use crate::{liner_date::{Day, Hour}, record_writer::RecordWriter}; use node115_base::daily_liner::is_file;

/// The declaration order makes the writer drop first.
#[allow(dead_code)]
pub struct DailyLiner {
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
    fn make(name: &str) -> Self {
        let now = Utc::now();
        // No slash at either end.

        if name.ends_with('/') || name.starts_with('/') {
            panic!("{name}");
        }
        let date = now.naive_utc().date();
        let registration =
            backend::retry("daily_liner", &format!("{}/data/{name}", STATIC_CONFIG.cham_dir));
        let stream = Some(RecordWriter::open(daily(Day(date), registration.name())));
        let directory = registration.name().to_owned();
        let last_time = Utc::now();
        Self { registration, stream, directory, date, last_time, hour: None, extra_flush: 0 }
    }

    /// The old writer drops before the look at the daily file, which is removed when it is empty.
    #[inline(never)]
    pub fn into_hourly(mut self) -> Self {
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
            && std::fs::metadata(&previous_path).map_or_else(|_| false, |m| m.len() == 0)
        {

            remove_file_if_exists(&previous_path).unwrap();
        }
        self
    }
}

impl DailyLiner {
    #[inline(never)]
    pub fn open(name: &str) -> Self {
        Self::make(name)
    }
}

fn daily(day: Day, dir: &str) -> String {
    format!("{dir}/{day}")
}

fn hourly(day: Day, hour: Hour, dir: &str) -> String {
    format!("{dir}/hourly/{day}/{hour}")
}

// Second users of the drops; without them the drops are inlined.
use std::{any::Any, fs::File, hint::black_box, io::{BufWriter, Write}, ptr::drop_in_place};

#[inline(never)]
pub fn keep(liner: DailyLiner) {
    black_box(drop_in_place::<RecordWriter> as *const ());
    black_box(BufWriter::<File>::flush as fn(&mut BufWriter<File>) -> _);
    black_box(drop_in_place::<std::io::Error> as *const ());
    black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
    black_box(calendar::error_drop());
    black_box(crate::liner::error_drop());
    let all: Box<dyn Any> = Box::new(liner);
    black_box(all);
}
