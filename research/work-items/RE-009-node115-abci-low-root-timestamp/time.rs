#![forbid(unsafe_code)]
use chrono::{DateTime, Utc};
use root_writers::Writer;
use std::io::Write;
#[inline(always)]
fn append(out: &mut Writer, data: &[u8]) {
    if let Err(e) = out.write_all(data) { eprintln!("hash error: {e}"); }
}
#[inline(always)]
pub fn write_time(value: DateTime<Utc>, out: &mut Writer) {
    append(out, &value.timestamp().to_le_bytes());
    append(out, &value.timestamp_subsec_nanos().to_le_bytes());
}
