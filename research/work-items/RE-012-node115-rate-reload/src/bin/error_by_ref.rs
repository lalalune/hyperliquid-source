//! The metadata error is tested through a reference.
include!("../forms.rs");

reload!(s, path, {
    let result = s.store.modified(path);
    if let Err(_) = &result {
        return false;
    }
    if let Ok(stamp) = result
        && stamp > s.modified
    {
        attempt!(s, path, stamp, s.store.log_fields());
    }
});
