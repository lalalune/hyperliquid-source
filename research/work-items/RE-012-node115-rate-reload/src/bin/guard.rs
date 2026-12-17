//! The comparison is a match guard.
include!("../forms.rs");

reload!(s, path, {
    match s.store.modified(path) {
        Ok(stamp) if stamp > s.modified => attempt!(s, path, stamp, s.store.log_fields()),
        _ => {}
    }
});
