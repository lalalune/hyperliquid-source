include!("../../../src/node115-base/src/record_writer.rs");

/// #115 serializes one record to a string. Only complete strings receive a line ending.
#[inline(never)]
pub fn frame<T: serde::Serialize>(liner: &mut RecordWriter, now: NaiveDateTime, record: &T) {
    match serde_json::to_string(record) {
        Ok(mut text) => {
            text.push('\n');
            liner.write_record(&now, text.as_bytes());
        }
        Err(error) => drop(error),
    }
}

#[inline(never)]
pub fn keep_error() {
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
}
