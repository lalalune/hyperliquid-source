//! The record writer of a report file. From RE-012-node115-tuple-line-writers/probe with the changes of RE-008-node115-event-writer/join.py. MIT.
use crate::{
    metrics::{Gate, FLUSH},
    opaque,
};
use chrono::{NaiveDate, NaiveDateTime, Timelike};
use serde::Serialize;
use std::{
    fs::{File, OpenOptions},
    io::{self, BufWriter, Write},
    sync::atomic::Ordering,
};

/// Opens its file on first use. 0x50 bytes.
pub struct Liner {
    file: Option<BufWriter<File>>,
    path: String,
    gate: Gate,
}

impl Liner {
    /// Stand-in for 0x14c3b30.
    #[inline(never)]
    pub fn new(path: String) -> Self {
        if let Some((parent, _)) = path.rsplit_once('/') {
            std::fs::create_dir_all(parent).unwrap();
        }
        Self {
            path,
            file: None,
            gate: Gate::new(),
        }
    }

    #[inline(never)]
    fn file<T>(&mut self) -> &mut BufWriter<File> {
        let path = &self.path;
        self.file.get_or_insert_with(|| {
            let file = OpenOptions::new().append(true).create(true).open(path.clone());
            BufWriter::with_capacity(
                0x4000,
                file.unwrap_or_else(|err| panic!("could not open {path}: {err}")),
            )
        })
    }

    /// 0x14c37f0.
    #[inline(never)]
    fn line<T>(&mut self, now: &NaiveDateTime, data: &[u8]) {
        if let Err(err) = self.file::<File>().write_all(data) {
            drop(err);
        }
        if self.gate.due(now) {
            self.flush::<File>();
        }
    }

    #[inline(always)]
    pub fn text<T>(&mut self, now: NaiveDateTime, text: &mut String) {
        text.push('\n');
        self.line::<T>(&now, text.as_bytes());
    }

    #[inline(always)]
    pub fn flush<T>(&mut self) {
        if let Err(err) = self.file::<T>().flush() {
            drop(err);
        }
    }
}

impl Drop for Liner {
    fn drop(&mut self) {
        self.flush::<File>();
    }
}

/// Stand-in for 0x1567ad0.
#[inline(never)]
pub fn hour(now: NaiveDateTime) -> u8 {
    u8::try_from(now.hour()).unwrap()
}

/// 0xb0 bytes.
#[repr(C)]
pub struct Writer {
    pub prefix: String,
    pub rest: [u64; 6],
    pub liner: Option<Liner>,
    pub date: NaiveDate,
    pub last: NaiveDateTime,
    pub hour: Option<u8>,
    pub flushed: bool,
}

impl Writer {
    /// Stand-in for 0x1546570.
    #[inline(never)]
    pub fn rolled(&self, now: NaiveDateTime) -> Option<((NaiveDate, Option<u8>), String)> {
        let date = now.date();
        match self.hour {
            Some(old) => {
                let hour = hour(now);
                (hour != old || date != self.date)
                    .then(|| ((date, Some(hour)), format!("{}/hourly/{date:?}/{hour}", self.prefix)))
            }
            None => (date != self.date).then(|| ((date, None), format!("{}/{date:?}", self.prefix))),
        }
    }

    #[inline(always)]
    pub fn write<T: Serialize>(&mut self, now: NaiveDateTime, record: &T) {
        let rolled = self.rolled(now);
        if let Some(liner) = &mut self.liner {
            if let Some(((date, hour), path)) = rolled {
                *liner = Liner::new(path);
                self.date = date;
                self.hour = hour;
            }
            Line { liner, now }.put(record);
            self.last = now;
            if self.flushed && FLUSH.load(Ordering::Relaxed) {
                self.flush::<T>();
            }
        }
    }

    #[inline(always)]
    pub fn flush<T>(&mut self) {
        if let Some(liner) = &mut self.liner {
            liner.flush::<T>();
        }
    }
}

struct Line<'a> {
    liner: &'a mut Liner,
    now: NaiveDateTime,
}

impl Line<'_> {
    #[inline]
    fn put<T: Serialize>(self, record: &T) {
        put(self.liner, &self.now, record)
    }
}

/// Another generic user of the drop glue, of the record's serializer and of vector growth.
#[inline(never)]
pub fn renew<T: Serialize>(liner: &mut Liner, name: &T) {
    let mut text = Vec::new();
    std::mem::forget(name.serialize(&mut serde_json::Serializer::new(&mut text)));
    text.extend_from_slice(itoa::Buffer::new().format(text.len() as u64).as_bytes());
    let mut sizes = Vec::new();
    for part in text.chunks(16) {
        sizes.extend_from_slice(&[part.len(), 1]);
    }
    for name in ["a", "b"] {
        if let Err(err) = std::fs::remove_file(name) {
            drop(err);
        }
    }
    if let Err(err) = std::fs::remove_dir("c") {
        drop(err);
    }
    *liner = Liner::new(format!("{sizes:?}"));
}

/// The line writer, for example 0x50e6e50.
#[inline(never)]
pub fn put<T: Serialize>(liner: &mut Liner, now: &NaiveDateTime, record: &T) {
    let _ = serde_json::to_string(record).map(|mut text| liner.text::<T>(*now, &mut text));
}

/// A second user keeps `OpenOptions::open::<String>` out of line.
#[inline(never)]
pub fn create(path: &str) -> io::Result<File> {
    let mut sizes: Vec<u64> = Vec::new();
    for part in path.as_bytes().chunks(16) {
        sizes.extend_from_slice(&[part.len() as u64, 1]);
    }
    unsafe { opaque(sizes.as_ptr().cast()) };
    OpenOptions::new().write(true).truncate(true).open(path.to_string())
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
