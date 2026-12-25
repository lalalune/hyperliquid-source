fn parsed(bytes: &[u8]) -> Option<LocalTimeType> {
    let zone = super::timezone::TimeZone::from_tz_data(bytes).ok()?;
    zone.find_local_time_type(0).ok().copied()
}
pub(crate) fn expected(data: &[u8], actual: Option<crate::posix_recurrence::TzifType<'_>>) {
    let target = parsed(data);
    assert_eq!(target.is_some(), actual.is_some(), "{data:?}");
    if let Some(row) = actual {
        assert_eq!(
            target.unwrap(),
            LocalTimeType::new(row.offset, row.daylight, row.name).unwrap()
        );
    }
}
