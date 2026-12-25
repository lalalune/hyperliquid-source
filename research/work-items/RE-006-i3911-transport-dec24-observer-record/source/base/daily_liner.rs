use crate::{frame::frame, record_writer::RecordWriter};
use chrono::{NaiveDate, NaiveDateTime, Timelike};
use std::{fmt::Debug, sync::atomic::{AtomicBool, Ordering}};
static EXTRA_FLUSH: AtomicBool = AtomicBool::new(false);
#[inline(never)]
pub fn enable() { EXTRA_FLUSH.store(true, Ordering::Relaxed) }
#[repr(C)]
pub struct DailyLiner { directory: String, registration: [u64; 6], stream: Option<RecordWriter>, date: NaiveDate, last_time: NaiveDateTime, hour: Option<u8>, extra_flush: bool }
const _: () = assert!(size_of::<Option<DailyLiner>>() == 0xb0);
impl DailyLiner {
    /// 0x1546570
    #[inline(never)]
    pub fn rotation(&self, time: NaiveDateTime) -> Option<(NaiveDate, Option<u8>, String)> {
        let date = time.date();
        if let Some(prev) = self.hour {
            let hour = u8::try_from(time.hour()).unwrap();
            if hour == prev && date == self.date { return None; }
            Some((date, Some(hour), format!("{}/hourly/{date:?}/{hour}", self.directory)))
        } else {
            if date == self.date { return None; }
            Some((date, None, format!("{}/{date:?}", self.directory)))
        }
    }
    #[inline(always)]
    fn flush(&mut self) { if let Some(s) = &mut self.stream { s.flush() } }
    #[inline(always)]
    fn select(&mut self, next: Option<(NaiveDate, Option<u8>, String)>) -> Option<&mut RecordWriter> {
        let stream = self.stream.as_mut()?;
        if let Some((date, hour, path)) = next {
            *stream = RecordWriter::open(path);
            self.date = date;
            self.hour = hour;
        }
        Some(stream)
    }
    #[inline]
    pub fn write<T: Debug>(&mut self, time: &NaiveDateTime, record: &T) {
        let next = self.rotation(*time);
        let Some(stream) = self.select(next) else { return };
        let line = Line { stream, time: *time };
        frame(line.stream, &line.time, record);
        self.last_time = *time;
        if self.extra_flush && EXTRA_FLUSH.load(Ordering::Relaxed) { self.flush(); }
    }
}
struct Line<'a> { stream: &'a mut RecordWriter, time: NaiveDateTime }
