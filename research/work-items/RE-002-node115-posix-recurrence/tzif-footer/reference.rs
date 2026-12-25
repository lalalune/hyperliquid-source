pub(crate) fn expected(data: &[u8]) -> Option<[i32; 2]> {
    let zone = super::TimeZone::from_tz_data(data).ok()?;
    Some(crate::TIMES.map(|t| zone.find_local_time_type(t).unwrap().offset()))
}
