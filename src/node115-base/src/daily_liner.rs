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
    // The three report writers test the byte at +0xaa against zero.
    extra_flush: u8,
}

impl DailyLiner {
    /// Reconstruct 0x1546700 with the configured application directory
    /// (STATIC_CONFIG.cham_dir at +24), UTC clock and random word source.
    /// The first clock read precedes name validation. The second can unwind
    /// through the copied directory, writer and finally the registration.
    ///
    /// # Panics
    /// A leading or trailing slash, two registration collisions, invalid
    /// configuration or failure to prepare the directory.
    #[must_use]
    pub fn open(
        cham_dir: &str,
        name: &str,
        mut clock: impl FnMut() -> NaiveDateTime,
        draw: impl FnOnce() -> u32,
    ) -> Self {
        let date = clock().date();
        assert!(!name.ends_with('/') && !name.starts_with('/'), "{name}");
        let registration =
            Registration::with_fallback("daily_liner", &format!("{cham_dir}/data/{name}"), || {
                name_suffix(generated_name(draw(), clock()))
            });
        let stream = Some(RecordWriter::open(daily(Day(date), registration.name())));
        let directory = registration.name().to_owned();
        let last_time = clock();
        Self {
            _registration: registration,
            stream,
            directory,
            date,
            last_time,
            hour: None,
            extra_flush: 0,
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
        if is_file(&previous) && fs::metadata(&previous).map_or_else(|_| false, |m| m.len() == 0) {
            remove_file_if_exists(&previous).unwrap();
        }
        self
    }

    /// At 0x1546570 a different bucket requests a replacement even for a late record.
    #[must_use]
    pub fn rotation(&self, time: &NaiveDateTime) -> Option<(NaiveDate, Option<u8>, String)> {
        self.select_bucket(*time)
    }

    // The report writers pass a separate copy of the timestamp to 0x1546570.
    fn select_bucket(&self, time: NaiveDateTime) -> Option<(NaiveDate, Option<u8>, String)> {
        let date = time.date();
        if let Some(prev) = self.hour {
            let hour = time::calendar_hour(&time);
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
        self.extra_flush = 1;
    }

    /// Flush the selected writer without changing the rotation or time gates.
    /// The ABCI sampler requests this after the handoff at 0x51c9c63.
    #[inline(always)]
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
        self.write_with(&time, |pending| {
            if let Some(line) = rows.json_line(stamp) {
                pending.stream.write_record(&pending.time, &line);
            }
        });
        Ok(stamp)
    }

    /// Write preframed bytes after selecting the bucket.
    pub fn write_record(&mut self, time: &NaiveDateTime, record: &[u8]) {
        self.write_with(time, |line| line.stream.write_record(&line.time, record));
    }

    /// Frame one byte-oriented line. A failed encoder discards its
    /// partial output and still returns to the timestamp publication step.
    #[inline(always)]
    pub fn write_line<E>(
        &mut self,
        time: &NaiveDateTime,
        encode: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
    ) {
        self.write_with(time, |line| write_frame(line.stream, &line.time, encode));
    }

    /// The TCP writers encode after selecting the stream. A failed encode
    /// skips the write and still publishes the timestamp.
    #[inline(always)]
    pub fn write_text_line<E>(
        &mut self,
        time: &NaiveDateTime,
        encode: impl FnOnce() -> Result<String, E>,
    ) {
        #[inline(never)]
        fn write_frame<E>(
            stream: &mut RecordWriter,
            time: &NaiveDateTime,
            encode: impl FnOnce() -> Result<String, E>,
        ) {
            if let Ok(mut text) = encode() {
                let now = *time;
                // 0x4774405 writes at the current end but uses the length
                // saved before reserving space for this UTF-8 character.
                text.push('\n');
                stream.write_record(&now, text.as_bytes());
            }
        }

        self.write_with(time, |line| write_frame(line.stream, &line.time, encode));
    }

    // The optional path is already owned here. A missing stream releases
    // it without publishing the timestamp. Replacement commits the bucket
    // only after the old writer has been dropped.
    #[inline(always)]
    fn select_stream(
        &mut self,
        next: Option<(NaiveDate, Option<u8>, String)>,
    ) -> Option<&mut RecordWriter> {
        let stream = self.stream.as_mut()?;
        if let Some((date, hour, path)) = next {
            *stream = RecordWriter::open(path);
            self.date = date;
            self.hour = hour;
        }
        Some(stream)
    }

    #[inline(always)]
    fn write_with(&mut self, time: &NaiveDateTime, write: impl FnOnce(&mut PendingLine)) {
        let Some(stream) = self.select_stream(self.select_bucket(*time)) else {
            return;
        };
        write(&mut PendingLine {
            stream,
            time: *time,
        });
        self.last_time = *time;
        if self.extra_flush != 0 && EXTRA_FLUSH.load(Ordering::Relaxed) {
            self.flush();
        }
    }

    #[must_use]
    pub fn directory(&self) -> &str {
        &self.directory
    }
}

// The traffic and LZ4 writers pass the selected stream together with a
// snapshot of the time. Publication and any extra flush happen afterwards.
struct PendingLine<'a> {
    stream: &'a mut RecordWriter,
    time: NaiveDateTime,
}

#[inline(never)]
fn write_frame<E>(
    stream: &mut RecordWriter,
    time: &NaiveDateTime,
    encode: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
) {
    // At 0x4774348 a failed encoder frees its partial buffer before
    // dropping the error. Keep that order even when the error drop panics.
    let mut bytes = Vec::with_capacity(128);
    if let Ok(mut bytes) = encode(&mut bytes).map(|()| bytes) {
        let now = *time;
        bytes.push(b'\n');
        stream.write_record(&now, &bytes);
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

// At 0x1502cfb the success payload is the first is_file result. If
// unlink failed and the file then disappeared, this still returns true.
fn remove_file_if_exists(path: &str) -> anyhow::Result<bool> {
    let present = is_file(path);
    if present {
        if let Err(error) = fs::remove_file(path) {
            let _ = crate::build_mode::cached_arguments();
            if is_file(path) {
                // #115 passes the diagnostic to the 10,000-byte formatter at 0x14ce760.
                let message = crate::limited_display::LimitedDisplay(format_args!(
                    "remove_file_if_exists {path}: {error}"
                ));
                return Err(anyhow::Error::msg(format!("{message}")));
            }
        }
    }
    Ok(present)
}

#[cfg(test)]
mod tests {
    use super::DailyLiner;
    use std::mem::{offset_of, size_of};

    #[test]
    fn removal_reports_initial_presence_on_both_sides_of_the_short_path_limit() {
        use std::fs;

        let root = std::env::temp_dir().join(format!("daily-unlink-{}", std::process::id()));
        let parent = root.join("a".repeat(180));
        fs::create_dir_all(&parent).unwrap();
        assert!(!super::remove_file_if_exists(parent.to_str().unwrap()).unwrap());
        for length in [383, 384] {
            let path = parent.join("b".repeat(length - parent.as_os_str().len() - 1));
            let name = path.to_str().unwrap();
            assert_eq!(name.len(), length);
            assert!(!super::remove_file_if_exists(name).unwrap());
            fs::write(&path, b"content").unwrap();
            assert!(super::remove_file_if_exists(name).unwrap());
            assert!(!path.exists());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn second_clock_failure_drops_the_writer_and_releases_the_registered_directory() {
        use std::{fs, panic::catch_unwind};

        let root = std::env::temp_dir().join(format!("daily-open-{}", std::process::id()));
        let configured = root.join("hl");
        let base = configured.to_str().unwrap();
        let day = chrono::NaiveDate::from_ymd_opt(2024, 2, 29)
            .unwrap()
            .and_hms_opt(23, 59, 59)
            .unwrap();
        let failed = catch_unwind(|| {
            let mut once = Some(day);
            DailyLiner::open(
                base,
                "abci",
                || once.take().expect("second clock read"),
                || unreachable!(),
            )
        });
        let error = failed.err().expect("the second clock read must unwind");
        assert_eq!(error.downcast_ref::<String>().unwrap(), "second clock read");
        let dir = configured.join("data/abci");
        assert_eq!(fs::metadata(dir.join("20240229")).unwrap().len(), 0);
        let next = DailyLiner::open(base, "abci", || day, || panic!("name still held"));
        assert_eq!(next.directory(), dir.to_str().unwrap());
        drop(next);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nonzero_local_flag_flushes_and_a_missing_stream_skips_publication() {
        use std::fs;

        let root = std::env::temp_dir().join(format!("report-flush-byte-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let now = chrono::NaiveDate::from_ymd_opt(2024, 2, 29)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let mut liner = DailyLiner::open(root.to_str().unwrap(), "tcp", || now, || unreachable!());
        let path = root.join("data/tcp/20240229");
        super::enable_extra_flush();
        liner.write_record(&now, b"first");
        liner.write_record(&now, b" buffered");
        assert_eq!(fs::read(&path).unwrap(), b"first");

        // Synthetic noncanonical bytes distinguish the zero test at
        // 0x476faaf from comparison with the public setter's value of one.
        liner.extra_flush = 2;
        liner.write_record(&now, b" second");
        assert_eq!(fs::read(&path).unwrap(), b"first buffered second");
        liner.extra_flush = u8::MAX;
        liner.write_record(&now, b" third");
        assert_eq!(fs::read(&path).unwrap(), b"first buffered second third");

        drop(liner.stream.take());
        let next = now + chrono::TimeDelta::days(1);
        liner.write_line(&next, |_| -> Result<(), ()> {
            panic!("encoded without stream")
        });
        assert_eq!(liner.last_time(), now);
        assert!(liner.rotation(&next).is_some());
        assert!(!root.join("data/tcp/20240301").exists());
        drop(liner);
        fs::remove_dir_all(root).unwrap();
    }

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
