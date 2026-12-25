//! Keeps the Debug body that rmp derives for `ValueWriteError` in the output.
//! No body is written here: the enum and its derive are those of the rmp crate,
//! and the caller is the derived Debug of `rmp_serde::encode::Error`.
use std::fmt::{Debug, Formatter, Result};

#[no_mangle]
pub fn show_encode_error(error: &rmp_serde::encode::Error, f: &mut Formatter<'_>) -> Result {
    Debug::fmt(error, f)
}
