use crate::record_writer::RecordWriter;
use chrono::NaiveDateTime;
use std::fmt::Debug;
/// Stand-in for the JSON line writers 0x14c3370 and 0x14c34f0.
pub fn frame<T: Debug>(stream: &mut RecordWriter, time: &NaiveDateTime, record: &T) {
    let mut text = format!("{record:?}");
    let now = *time;
    text.push('\n');
    stream.write_record(&now, text.as_bytes());
}
