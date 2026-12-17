//! An unchanged file returns before the read.
include!("../forms.rs");

reload!(s, path, {
    let result = s.store.modified(path);
    let Ok(stamp) = result else { return false };
    if stamp <= s.modified {
        return false;
    }
    attempt!(s, path, stamp, s.store.log_fields());
});
