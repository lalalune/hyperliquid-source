//! The recovered form, as in `TrackedMultiplier::reload_if_changed`.
include!("../forms.rs");

reload!(s, path, {
    let result = s.store.modified(path);
    let Ok(stamp) = result else { return false };
    if stamp > s.modified {
        attempt!(s, path, stamp, s.store.log_fields());
    }
});
