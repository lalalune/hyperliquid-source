use crate::{metrics::FLUSH, opaque};
use chrono::{NaiveDate, NaiveDateTime, Timelike};
use std::{
    fmt::Debug,
    fs::{File, OpenOptions},
    io::{self, BufWriter, Write},
    sync::atomic::Ordering,
};

/// Opens its file on first use. 0x50 bytes.
pub struct Liner {
    file: Option<BufWriter<File>>,
    path: String,
    interval: f64,
    last: Option<NaiveDateTime>,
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
            interval: 1.0,
            last: None,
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

    /// Stand-in for 0x14c37f0.
    #[inline(never)]
    pub fn line(&mut self, now: NaiveDateTime, data: &[u8]) {
        self.file().write_all(data).unwrap();
        self.last = Some(now);
        self.interval += 1.0;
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

    pub fn write<T: Debug>(&mut self, now: &NaiveDateTime, record: &T) {
        let now = *now;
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
    fn put<T: Debug>(self, record: &T) {
        put(self.liner, &self.now, record)
    }
}

/// Generic users of the drop glue, in the unit of `Writer::write`.
#[inline(never)]
pub fn renew<T: Debug>(liner: &mut Liner, name: &T) {
    *liner = Liner::new(format!("{name:?}"));
}

/// Stand-in for 0x50e6e50, which writes JSON.
pub fn put<T: Debug>(liner: &mut Liner, now: &NaiveDateTime, record: &T) {
    let mut text = format!("{record:?}");
    for part in ["[", ",", "]"] {
        if text.contains(part) {
            text = text.replacen(part, " ", 1);
        }
    }
    text.push('\n');
    liner.line(*now, text.as_bytes());
}

/// A second user keeps `OpenOptions::open::<String>` out of line.
#[inline(never)]
pub fn create(path: &str) -> io::Result<File> {
    unsafe { opaque(path.as_ptr()) };
    OpenOptions::new().write(true).truncate(true).open(path.to_string())
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
