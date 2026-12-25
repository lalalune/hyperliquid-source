//! Line streams, one file per day or hour.
use chrono::{NaiveDate, Timelike};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use crate::time::{now, Cadence, Sample};

pub static EXTRA_FLUSH: AtomicBool = AtomicBool::new(false);

pub struct Liner { path: String, writer: Option<BufWriter<File>>, gate: Cadence }
impl Liner {
    #[inline(never)]
    pub fn new(path: String) -> Self {
        std::fs::create_dir_all(&path).unwrap();
        Liner { path, writer: None, gate: Cadence { interval: std::hint::black_box(60.0), last: None } }
    }
    #[inline(never)]
    fn writer(&mut self) -> &mut BufWriter<File> {
        let path = &self.path;
        self.writer.get_or_insert_with(|| BufWriter::with_capacity(16 * 1024, OpenOptions::new().append(true).create(true).open(path).unwrap_or_else(|e| panic!("{path}: {e}"))))
    }
    pub(crate) fn flush(&mut self) {
        if let Err(e) = self.writer().flush() { drop(e) }
    }
    #[inline(never)]
    pub fn append(&mut self, now: &Sample, record: &[u8]) {
        if let Err(e) = self.writer().write_all(record) { drop(e) }
        if self.gate.tick(*now) { self.flush() }
    }
}
impl Drop for Liner {
    fn drop(&mut self) { self.flush() }
}

pub struct DailyLiner {
    directory: String,
    name: (String, String),
    stream: Option<Liner>,
    date: NaiveDate,
    last: Sample,
    hour: Option<u8>,
    extra_flush: bool,
}
struct Pending<'a> { stream: &'a mut Liner, now: Sample }

impl DailyLiner {
    pub fn open(directory: String) -> Self {
        let now = now();
        DailyLiner { stream: Some(Liner::new(directory.clone())), name: (directory.clone(), directory.clone()), directory, date: now.0.date(), last: now, hour: Some(0), extra_flush: false }
    }
    pub fn into_hourly(mut self, now: &Sample) -> Self {
        let date = now.0.date();
        let hour = now.0.hour() as u8;
        self.date = date;
        self.hour = Some(hour);
        self.stream = Some(Liner::new(format!("{}/hourly/{date}/{hour}", self.directory)));
        self
    }
    #[inline(never)]
    pub fn rotation(&self, now: &Sample) -> Option<(NaiveDate, Option<u8>, String)> {
        let date = now.0.date();
        let dir = &self.directory;
        if let Some(hour) = self.hour {
            let h = now.0.hour() as u8;
            if h == hour && date == self.date { return None; }
            return Some((date, Some(h), format!("{dir}/hourly/{date}/{h}")));
        }
        if date == self.date { return None; }
        Some((date, None, format!("{dir}/{date}")))
    }
    #[inline(always)]
    pub(crate) fn write<T: Line>(&mut self, now: &Sample, record: &T) {
        let next = self.rotation(now);
        let Some(stream) = &mut self.stream else { return };
        if let Some((date, hour, path)) = next {
            *stream = Liner::new(path);
            self.date = date;
            self.hour = hour;
        }
        {
            let line = Pending { stream, now: *now };
            frame(line.stream, &line.now, record);
        }
        self.last = *now;
        if self.extra_flush && EXTRA_FLUSH.load(Ordering::Relaxed) {
            if let Some(stream) = &mut self.stream { stream.flush() }
        }
    }
}
pub(crate) trait Line { fn encode(&self, out: &mut Vec<u8>) -> std::io::Result<()>; }
#[inline(never)]
fn frame<T: Line>(stream: &mut Liner, now: &Sample, record: &T) {
    let mut text = Vec::with_capacity(128);
    if record.encode(&mut text).is_ok() {
        text.push(b'\n');
        stream.append(now, &text);
    }
}

#[inline(never)]
pub fn error_drop() -> usize { std::ptr::drop_in_place::<std::io::Error> as usize ^ std::ptr::drop_in_place::<Option<BufWriter<File>>> as usize ^ std::ptr::drop_in_place::<Liner> as usize }
