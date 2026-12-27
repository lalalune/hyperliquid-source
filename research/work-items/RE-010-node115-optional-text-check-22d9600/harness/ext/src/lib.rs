//! Check of a text in a crate of its own. It is no inline function: ThinLTO imports it into the callers.
#![forbid(unsafe_code)]
pub use dec::Error;
use dec::{parse_decimal, MAX_TEXT};

fn number(text: &str) -> Result<f64, Error> {
    parse_decimal(text)?.to_f64().ok_or(Error::NotANumber)
}

/// A text of at most 100 bytes that is not a negative number. A text that is no number is accepted.
pub fn check(text: &str) -> Result<(), Error> {
    if text.len() > MAX_TEXT {
        return Err(Error::TooLong);
    }
    if number(text).is_ok_and(|value| value < 0.0) {
        return Err(Error::Negative);
    }
    Ok(())
}
