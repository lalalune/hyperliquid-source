/// Materialize the standard Error vtable for the locked serde_json error.
#[unsafe(no_mangle)]
pub fn as_error(e: &serde_json::Error) -> &(dyn core::error::Error + 'static) {
    e
}
