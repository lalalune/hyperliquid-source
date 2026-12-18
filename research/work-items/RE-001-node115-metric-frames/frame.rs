#[inline(never)]
pub fn frame<T: Serialize>(liner: &mut Liner, now: NaiveDateTime, record: &T) {
    match serde_json::to_string(record) {
        Ok(mut text) => liner.text(now, &mut text),
        Err(err) => drop(err),
    }
}
