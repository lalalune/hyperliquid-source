//! The metadata error is tested with `is_err`.
include!("../forms.rs");

reload!(s, path, {
    let result = s.store.modified(path);
    if result.is_err() {
        return false;
    }
    if let Ok(stamp) = result
        && stamp > s.modified
    {
        attempt!(s, path, stamp, s.store.log_fields());
    }
});
