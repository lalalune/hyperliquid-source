//! The shared error and the `f64` conversion that returns it.

use rust_decimal::{prelude::FromPrimitive, Decimal};

include!("tags.rs");

/// The error is built before the result is known and dropped on success.
pub fn decimal_from_f64(value: f64) -> Result<Decimal, Error> {
    Ok(Decimal::from_f64(value).ok_or(Error::E176)?)
}

/// A second place that drops an `Error`, so its drop glue stays out of line.
pub fn succeeded(result: Result<(), Error>) -> bool {
    result.is_ok()
}
