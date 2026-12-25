
/// One JSON line of a record, or nothing if it cannot be serialized.
#[inline(never)]
pub fn put_owned<T: Serialize>(liner: &mut Liner, now: &NaiveDateTime, record: &T) {
    let Ok(text) = serde_json::to_string(record) else { return };
    liner.owned(*now, text);
}
