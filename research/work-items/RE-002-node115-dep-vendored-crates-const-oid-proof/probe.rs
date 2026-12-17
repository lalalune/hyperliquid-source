#[no_mangle]
pub fn oid_debug(value: &&ObjectIdentifier, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(*value, f)
}
