#[inline(never)]
pub fn put_pruned<A: Serialize, T: Serialize>(
    liner: &mut Liner,
    now: &NaiveDateTime,
    record: &(A, (&str, u64, u64, &Vec<T>)),
) {
    if let Ok(mut text) = serde_json::ser::format_pruned(record) {
        liner.text(*now, &mut text);
    }
}
