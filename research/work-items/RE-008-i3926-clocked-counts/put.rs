#[inline(never)]
pub fn put_sizes<A: Serialize, K: Serialize, T: Serialize>(
    liner: &mut Liner,
    now: &NaiveDateTime,
    record: &(A, &serde_json::ser::StatsView<'_, '_, K, T>),
) {
    let _ = serde_json::ser::format_sizes(record).map(|mut text| liner.text(*now, &mut text));
}
