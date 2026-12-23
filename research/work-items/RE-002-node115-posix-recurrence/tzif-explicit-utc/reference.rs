pub(crate) fn expected(data: &[u8], queries: &[i64]) -> Option<Vec<(i32, bool)>> {
    let zone = super::timezone::TimeZone::from_tz_data(data).ok()?;
    Some(
        queries
            .iter()
            .map(|&q| {
                let row = zone.find_local_time_type(q).unwrap();
                (row.offset(), row.is_dst())
            })
            .collect(),
    )
}
