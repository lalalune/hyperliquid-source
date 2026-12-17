//! The empty log fields are a literal at the call.
include!("../forms.rs");

reload!(s, path, {
    let result = s.store.modified(path);
    let Ok(stamp) = result else { return false };
    if stamp > s.modified {
        attempt!(
            s,
            path,
            stamp,
            net_utils::rate_config::LogFields(None, 0, 0, 0, 0, 0, 0)
        );
    }
});
