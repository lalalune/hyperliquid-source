// Separate compilation preserves the call across the timestamp boundary.
// The body is the same conversion as node115_base::time::unix_millis.
#[no_mangle]
pub fn timestamp_millis(t: &chrono::NaiveDateTime) -> u64 {
    t.and_utc().timestamp_millis().max(0) as u64
}
