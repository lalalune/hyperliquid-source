//! #3912. Unlinked formatter dispatch and message-literal controls.
#![forbid(unsafe_code)]
use std::fmt::{self, Debug, Display, Formatter};

use node115_tif_name_codec::Tif;
use rmp::encode::ValueWriteError;

#[inline(never)]
pub fn time_in_force(v: &&Tif, f: &mut Formatter<'_>) -> fmt::Result {
    Debug::fmt(v, f)
}
#[inline(never)]
pub fn value_error(e: &ValueWriteError<std::io::Error>, f: &mut Formatter<'_>) -> fmt::Result {
    Display::fmt(e, f)
}

// Inferred Display stand-in. The parent is the axum JsonRejection formatter.
// Only the observed constant diagnostic, not the cause type, is represented.
pub struct JsonBodyError;
impl Display for JsonBodyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("Failed to deserialize the JSON body into the target type")
    }
}
#[inline(never)]
#[cfg(not(single))]
pub fn time_in_force_value(v: &Tif, f: &mut Formatter<'_>) -> fmt::Result {
    Debug::fmt(v, f)
}

fn main() {
    #[cfg(not(single))]
    std::hint::black_box(time_in_force_value as fn(_, _) -> _);
    std::hint::black_box(time_in_force as fn(_, _) -> _);
    std::hint::black_box(value_error as fn(_, _) -> _);
    std::hint::black_box(<JsonBodyError as Display>::fmt as fn(_, _) -> _);
}
