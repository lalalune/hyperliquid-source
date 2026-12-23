pub(crate) fn expected(data: &[u8], queries: &[i64]) -> Option<Vec<Option<i32>>> {
    let zone = super::timezone::TimeZone::from_tz_data(data).ok()?;
    Some(
        queries
            .iter()
            .map(|&q| zone.find_local_time_type(q).ok().map(|r| r.offset()))
            .collect(),
    )
}
