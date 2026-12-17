//! The timestamp is bound by one `if let` chain.
include!("../forms.rs");

reload!(s, path, {
    if let Ok(stamp) = s.store.modified(path)
        && stamp > s.modified
    {
        attempt!(s, path, stamp, s.store.log_fields());
    }
});
