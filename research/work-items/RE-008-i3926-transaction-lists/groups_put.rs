#[inline(never)]
pub fn put_items<A: Serialize, K: Serialize>(
    liner: &mut Liner,
    now: &NaiveDateTime,
    record: &(A, (&str, &Vec<(&K, Vec<&K>)>)),
) {
    let _ = serde_json::ser::format_items(record).map(|mut text| liner.text(*now, &mut text));
}
