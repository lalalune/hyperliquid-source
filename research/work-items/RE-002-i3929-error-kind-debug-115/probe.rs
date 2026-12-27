// Keep the actual sysroot Debug implementation in the post-LTO object.
use std::{fmt, io::ErrorKind};

type Writer = fn(&ErrorKind, &mut fmt::Formatter<'_>) -> fmt::Result;

#[no_mangle]
pub static ERROR_KIND_DEBUG: Writer = <ErrorKind as fmt::Debug>::fmt;

// Negative build. This second use changes the layout of the string table.
#[cfg(wrapper)]
#[no_mangle]
pub fn format_kind(kind: &ErrorKind, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(kind, formatter)
}
