#![forbid(unsafe_code)]
//! Rolling line file: the generic writer and its byte sink. Names are inferred.
use chrono::{NaiveDateTime, Utc};
use serde::Serialize;
pub struct Liner { pub out: Vec<u8>, pub at: Option<NaiveDateTime>, pub n: u64 }
pub struct Rolling { pub path: String, pub open: Option<Liner>, pub last: Option<NaiveDateTime> }
impl Liner {
    /// Append raw bytes at a given time (0x14c37f0; body is a stand-in).
    #[inline(never)]
    fn line(&mut self, now: NaiveDateTime, data: &[u8]) {
        self.out.extend_from_slice(data);
        self.at = Some(now);
        self.n += 1;
    }
    fn text(&mut self, now: NaiveDateTime, text: &mut String) {
        text.push('\n');
        self.line(now, text.as_bytes());
    }
    /// Append one finished line (0x14c38a0).
    #[inline(never)]
    pub fn owned(&mut self, now: NaiveDateTime, mut text: String) {
        self.text(now, &mut text);
    }
    #[inline(never)]
    pub fn push<T: Serialize>(&mut self, now: &NaiveDateTime, value: &T) {
        let Ok(text) = serde_json::to_string(value) else { return };
        self.owned(*now, text);
    }
}
impl Rolling {
    #[inline(never)]
    pub fn roll(&mut self, now: NaiveDateTime) { if self.open.is_none() { self.open = Some(Liner { out: vec![], at: Some(now), n: 0 }) } }
    pub fn record<T: Serialize>(&mut self, value: T) -> NaiveDateTime {
        let now = Utc::now().naive_utc();
        let row = (now, value);
        self.roll(now);
        if let Some(open) = &mut self.open {
            open.push(&now, &row);
            self.last = Some(now);
        }
        now
    }
}

/// Another generic user of the destructor of `io::Error`, so that it stays a function in this unit.
#[inline(never)]
pub fn tidy<T: AsRef<std::path::Path>>(names: &[T]) {
    for name in names {
        if let Err(err) = std::fs::remove_file(name) { drop(err); }
    }
    if let Err(err) = std::fs::remove_dir("c") { drop(err); }
}
