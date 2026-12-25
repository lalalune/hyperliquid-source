pub(crate) fn expected(
    text: &[u8],
    ext: bool,
    t: i64,
) -> Option<(i32, crate::posix_recurrence::LocalOffset)> {
    use crate::{posix_recurrence::LocalOffset as Local, MappedLocalTime as Map};
    let zone = TransitionRule::from_tz_string(text, ext).ok()?;
    let utc = zone.find_local_time_type(t).unwrap().offset();
    let local = match zone.find_local_time_type_from_local(t, 2024).unwrap() {
        Map::None => Local::Gap,
        Map::Single(v) => Local::Unique(v.offset()),
        Map::Ambiguous(a, b) => Local::Fold {
            lower: a.offset(),
            higher: b.offset(),
        },
    };
    Some((utc, local))
}
