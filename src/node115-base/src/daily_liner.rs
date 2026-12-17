//! Registered line streams and timestamp-driven path selection in node #115.
use crate::liner_date::{Day, Hour};
use crate::record_writer::RecordWriter;
use crate::registration::{Registration, generated_name, name_suffix};
use crate::time;
use chrono::{NaiveDate, NaiveDateTime};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{fs, path::Path};

// Zero-initialized byte at 0x64ffe50. The observed setter only enables it.
static EXTRA_FLUSH: AtomicBool = AtomicBool::new(false);

/// Enable the process-wide flush request for participating streams.
pub fn enable_extra_flush() {
    EXTRA_FLUSH.store(true, Ordering::Relaxed);
}

/// Failure boundaries in the producer, without modeling panic unwinding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CollectorError {
    Denominator,
    Clock(crate::time_producer::Error),
}

/// The directory and its registration precede the writer at +0x48.
/// Only the directory, date (+0x98) and optional hour (+0xa8) enter rotation.
pub struct DailyLiner {
    // Drop the writer before freeing the directory and releasing the name
    // (0x57e1f80). Rust places this field after both strings in memory.
    stream: Option<RecordWriter>,
    directory: String,
    _registration: Registration,
    date: NaiveDate,
    last_time: NaiveDateTime,
    hour: Option<u8>,
    extra_flush: bool,
}

impl DailyLiner {
    /// Reconstruct 0x1546700 with the resolved home, UTC clock and random
    /// word source supplied by the caller. The initial date precedes registration.
    ///
    /// # Panics
    /// A leading or trailing slash, two registration collisions, invalid
    /// configuration or failure to prepare the directory.
    #[must_use]
    pub fn open(
        home: &str,
        name: &str,
        mut clock: impl FnMut() -> NaiveDateTime,
        draw: impl FnOnce() -> u32,
    ) -> Self {
        let date = clock().date();
        assert!(!name.ends_with('/') && !name.starts_with('/'), "{name}");
        let registration =
            Registration::with_fallback("daily_liner", &format!("{home}/data/{name}"), || {
                name_suffix(generated_name(draw(), clock()))
            });
        let stream = RecordWriter::open(daily(Day(date), registration.name()));
        let directory = registration.name().to_owned();
        Self {
            directory,
            _registration: registration,
            stream: Some(stream),
            date,
            last_time: clock(),
            hour: None,
            extra_flush: false,
        }
    }

    /// Switch to hourly paths as at 0x1546000. This can remove an empty
    /// daily file for the selected date after replacing the writer.
    ///
    /// # Panics
    /// The new stream cannot be prepared or an empty daily file cannot be removed.
    #[must_use]
    pub fn into_hourly(mut self, now: &NaiveDateTime) -> Self {
        let date = now.date();
        let hour = time::calendar_hour(now);
        self.date = date;
        self.hour = Some(hour);
        let previous = daily(Day(date), &self.directory);
        self.stream = Some(RecordWriter::open(hourly(
            Day(date),
            Hour(hour),
            &self.directory,
        )));
        if is_file(&previous) && fs::metadata(&previous).is_ok_and(|m| m.len() == 0) {
            remove_file_if_exists(&previous).unwrap();
        }
        self
    }

    /// At 0x1546570 a different bucket requests a replacement even for a late record.
    #[must_use]
    pub fn rotation(&self, time: &NaiveDateTime) -> Option<(NaiveDate, Option<u8>, String)> {
        let date = time.date();
        if let Some(prev) = self.hour {
            let hour = time::calendar_hour(time);
            if hour == prev && date == self.date {
                return None;
            }
            Some((
                date,
                Some(hour),
                hourly(Day(date), Hour(hour), &self.directory),
            ))
        } else {
            if date == self.date {
                return None;
            }
            Some((date, None, daily(Day(date), &self.directory)))
        }
    }

    /// Opt this stream into the process-wide flush request.
    pub fn request_extra_flush(&mut self) {
        self.extra_flush = true;
    }

    /// Flush the selected writer without changing the rotation or time gates.
    /// The ABCI sampler requests this after the handoff at 0x51c9c63.
    pub fn flush(&mut self) {
        if let Some(stream) = &mut self.stream {
            stream.flush();
        }
    }

    /// Initially the second clock read in the constructor. Each completed
    /// write attempt publishes its time here, including late timestamps.
    #[must_use]
    pub fn last_time(&self) -> NaiveDateTime {
        self.last_time
    }

    /// Project the requested keys before reading UTC (0x5a71d90).
    /// No hits still produces a frame. A denominator assertion aborts
    /// the entire batch before the writer can sample the clock.
    pub fn collect_latency(
        &mut self,
        trackers: &crate::latency_ema_projection::Trackers,
        keys: &std::collections::BTreeSet<crate::latency_ema_projection::Key>,
        clock: impl FnOnce() -> (i64, u64),
    ) -> Result<(), CollectorError> {
        let rows = trackers
            .build_rows(keys)
            .map_err(|_| CollectorError::Denominator)?;
        let (seconds, nanos) = clock();
        self.write_collector(rows, seconds, nanos)
            .map_err(CollectorError::Clock)?;
        Ok(())
    }

    /// Consume projected rows with one supplied realtime sample (0x4e3dfb0).
    /// The same reading drives rotation, JSON, the flush gate and the return.
    /// Clock errors stand in for failure before the target enters rotation.
    pub fn write_collector(
        &mut self,
        rows: crate::latency_ema_projection::line::Rows,
        seconds: i64,
        nanos: u64,
    ) -> Result<crate::latency_ema_projection::line::Stamp, crate::time_producer::Error> {
        let stamp = time::collector_stamp(seconds, nanos)?;
        let time = chrono::DateTime::from_timestamp(seconds, stamp[2])
            .ok_or(crate::time_producer::Error::DateRange)?
            .naive_utc();
        self.write_with(&time, |stream| {
            if let Some(line) = rows.json_line(stamp) {
                stream.write_record(&time, &line);
            }
        });
        Ok(stamp)
    }

    /// Write preframed bytes after selecting the bucket.
    pub fn write_record(&mut self, time: &NaiveDateTime, record: &[u8]) {
        self.write_with(time, |stream| stream.write_record(time, record));
    }

    /// Frame one line as at 0x50e3c30. A failed encoder discards its
    /// partial output and still returns to the timestamp publication step.
    pub fn write_line<E>(
        &mut self,
        time: &NaiveDateTime,
        encode: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
    ) {
        self.write_with(time, |stream| {
            let mut bytes = Vec::with_capacity(128);
            if encode(&mut bytes).is_ok() {
                bytes.push(b'\n');
                stream.write_record(time, &bytes);
            }
        });
    }

    fn write_with(&mut self, time: &NaiveDateTime, write: impl FnOnce(&mut RecordWriter)) {
        let next = self.rotation(time);
        let Some(stream) = self.stream.as_mut() else {
            return;
        };
        if let Some((date, hour, path)) = next {
            *stream = RecordWriter::open(path);
            self.date = date;
            self.hour = hour;
        }
        write(stream);
        self.last_time = *time;
        if self.extra_flush && EXTRA_FLUSH.load(Ordering::Relaxed) {
            stream.flush();
        }
    }

    #[must_use]
    pub fn directory(&self) -> &str {
        &self.directory
    }
}

fn daily(day: Day, dir: &str) -> String {
    format!("{dir}/{day}")
}
fn hourly(day: Day, hour: Hour, dir: &str) -> String {
    format!("{dir}/hourly/{day}/{hour}")
}

/// Shared by daily output and the IP configuration loader at 0x1500d20.
/// Follows symlinks and forces the argument cache only on a second probe failure.
#[inline(never)]
pub fn is_file(path: &str) -> bool {
    if !Path::new(path).exists() {
        return false;
    }
    match fs::metadata(path) {
        Ok(metadata) => metadata.is_file(),
        Err(_error) => {
            let _ = crate::build_mode::cached_arguments();
            false
        }
    }
}

// The unlink helper at 0x1502b80 tolerates a concurrent disappearance.
fn remove_file_if_exists(path: &str) -> anyhow::Result<()> {
    if is_file(path) {
        if let Err(error) = fs::remove_file(path) {
            let _ = crate::build_mode::cached_arguments();
            if is_file(path) {
                anyhow::bail!("remove_file_if_exists {path}: {error}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::DailyLiner;
    use std::mem::{offset_of, size_of};

    #[test]
    fn registration_and_writer_offsets_match_the_release_path() {
        assert_eq!(size_of::<DailyLiner>(), 176);
        assert_eq!(offset_of!(DailyLiner, directory), 0);
        assert_eq!(offset_of!(DailyLiner, _registration), 24);
        assert_eq!(offset_of!(DailyLiner, stream), 72);
        assert_eq!(offset_of!(DailyLiner, date), 152);
        assert_eq!(offset_of!(DailyLiner, last_time), 156);
        assert_eq!(offset_of!(DailyLiner, hour), 168);
        assert_eq!(offset_of!(DailyLiner, extra_flush), 170);
    }
}
