//! Stand-in for the prepared output stream (80 bytes).
use std::{fs::File, hint::black_box, io::{BufWriter, Write}};
use chrono::NaiveDateTime;
pub struct Liner { writer: Option<BufWriter<File>>, path: String }
impl Liner {
    #[inline(never)]
    pub fn writer(&mut self) -> &mut BufWriter<File> {
        let path = &self.path;
        self.writer.get_or_insert_with(|| BufWriter::with_capacity(16 * 1024, File::create(path.clone()).unwrap_or_else(|e| panic!("{path}: {e}"))))
    }
}
impl Drop for Liner { #[inline] fn drop(&mut self) { if let Err(e) = self.writer().flush() { drop(e) } } }
#[repr(C)]
pub struct RecordWriter { stream: Liner, interval: f64, last: Option<NaiveDateTime> }
const _: () = assert!(size_of::<Option<RecordWriter>>() == 0x50);
impl RecordWriter {
    #[inline(never)]
    pub fn open(path: String) -> Self {
        std::fs::create_dir_all(&path).unwrap();
        Self { interval: black_box(60.0), last: None, stream: Liner { path, writer: None } }
    }
    #[inline(never)]
    pub fn write_record(&mut self, time: &NaiveDateTime, record: &[u8]) {
        if let Err(e) = self.stream.writer().write_all(record) { drop(e) }
        if self.last.is_none_or(|l| l < *time) { self.last = Some(*time); self.flush(); }
    }
    #[inline(never)]
    pub fn flush(&mut self) { if let Err(e) = self.stream.writer().flush() { drop(e) } }
}
