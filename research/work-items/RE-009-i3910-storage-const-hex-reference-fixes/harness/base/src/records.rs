use crate::metrics::Gate;
use chrono::NaiveDateTime;
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::hint::black_box;
use std::io::{self, BufWriter, Write};

pub struct Liner {
    file: Option<BufWriter<File>>,
    path: String,
    gate: Gate,
}

impl Liner {
    pub fn new(path: String) -> Self {
        Self {
            file: None,
            path,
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

    /// 0x14c37f0: buffered line append with timed flush.
    #[cfg(not(feature = "neg_line_stub"))]
    #[inline(never)]
    fn line(&mut self, now: NaiveDateTime, data: &[u8]) {
        if let Err(err) = self.file().write_all(data) {
            drop(err);
        }
        if self.gate.due(now) {
            self.flush();
        }
    }

    /// Compiled negative control: stand-in stub instead of 0x14c37f0.
    #[cfg(feature = "neg_line_stub")]
    #[inline(never)]
    fn line(&mut self, now: NaiveDateTime, data: &[u8]) {
        black_box((&mut self.path, now, data));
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

/// 0x38dc850 when instantiated on `(B256, (), &Code)`.
#[inline(never)]
pub fn put<T: Serialize>(liner: &mut Liner, now: &NaiveDateTime, record: &T) {
    match serde_json::to_string(record) {
        Ok(mut text) => liner.text(*now, &mut text),
        Err(err) => drop(err),
    }
}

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

#[inline(never)]
pub fn create(path: &str) -> io::Result<File> {
    let mut sizes: Vec<u64> = Vec::new();
    for part in path.as_bytes().chunks(16) {
        sizes.extend_from_slice(&[part.len() as u64, 1]);
    }
    black_box(&sizes);
    let res = OpenOptions::new().write(true).truncate(true).open(path.to_string());
    if let Err(ref _e) = res {
        let e2 = io::Error::new(io::ErrorKind::Other, "x");
        let b: Box<dyn std::error::Error> = Box::new(e2);
        black_box(&b);
    }
    res
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
