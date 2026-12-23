use crate::{
    metrics::{Gate, FLUSH},
    opaque,
};
use chrono::{DateTime, NaiveDate, NaiveDateTime, Timelike, Utc};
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
    fn file(&mut self) -> &mut BufWriter<File> {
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
    fn line(&mut self, now: NaiveDateTime, data: &[u8]) {
        if let Err(err) = self.file().write_all(data) {
            drop(err);
        }
        if self.gate.due(now) {
            self.flush();
        }
    }

    pub fn text(&mut self, now: NaiveDateTime, text: &mut String) {
        text.push('\n');
        self.line(now, text.as_bytes());
    }

    pub fn flush(&mut self) {
        if let Err(err) = self.file().flush() {
            drop(err);
        }
    }
}

impl Drop for Liner {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Stand-in for 0x1567ad0.
#[inline(never)]
pub fn hour(now: NaiveDateTime) -> u8 {
    u8::try_from(now.hour()).unwrap()
}

/// 0xb0 bytes. The open file is released first.
pub struct Writer {
    pub liner: Option<Liner>,
    pub prefix: String,
    pub registration: Registration,
    pub date: NaiveDate,
    pub last: NaiveDateTime,
    pub hour: Option<u8>,
    pub flushed: bool,
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Writer, prefix) == 0);
    assert!(offset_of!(Writer, registration) == 0x18);
    assert!(offset_of!(Writer, liner) == 0x48);
    assert!(offset_of!(Writer, date) == 0x98);
    assert!(offset_of!(Writer, last) == 0x9c);
    assert!(offset_of!(Writer, hour) == 0xa8);
    assert!(size_of::<Writer>() == 0xb0);
};

/// 0x30 bytes, released by 0x1570bf0 before its name. The other words are not claimed.
#[repr(C)]
pub struct Registration {
    name: String,
    rest: [u64; 3],
}

impl Drop for Registration {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { opaque(self.name.as_ptr()) }
    }
}

impl Writer {
    /// Writes the record with the present time, 0x4e3d890.
    pub fn append<T: Serialize>(&mut self, record: T) -> DateTime<Utc> {
        let now = Utc::now();
        self.write(now.naive_utc(), &(now.naive_utc(), record));
        now
    }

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
                self.flush();
            }
        }
    }

    pub fn flush(&mut self) {
        if let Some(liner) = &mut self.liner {
            liner.flush();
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
pub fn put<T: Serialize>(liner: &mut Liner, now: &NaiveDateTime, record: &T) {
    match serde_json::to_string(record) {
        Ok(mut text) => liner.text(*now, &mut text),
        Err(err) => drop(err),
    }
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
