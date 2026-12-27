#![forbid(unsafe_code)]
//! 0x25d5950 and 0x50bb630: a number text of a `VoteGlobalAction`, handed on if it is short and not negative.
pub use dec::{Error, MAX_TEXT};

/// The check is a function of its own in another codegen unit; thin LTO inlines it into the caller.
pub mod check {
    use dec::{parse_decimal, Error, MAX_TEXT};

    fn number(text: &str) -> Result<f64, Error> {
        parse_decimal(text)?.to_f64().ok_or(Error::NotANumber)
    }

    /// Only text over 100 bytes (0x158) and a negative number (0x154) are refused. Text that does not
    /// parse, or whose decimal has no float value, passes; its error is released.
    pub fn check_number(text: &str) -> Result<(), Error> {
        if text.len() > MAX_TEXT {
            return Err(Error::TooLong);
        }
        if number(text).is_ok_and(|value| value < 0.0) {
            return Err(Error::Negative);
        }
        Ok(())
    }
}

pub mod text {
    use super::check::check_number;
    use dec::Error;

    /// The same text, if `check_number` accepts it.
    #[inline(never)]
    pub fn number_text(text: String) -> Result<String, Error> {
        check_number(&text)?;
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::{text::number_text, Error};

    #[test]
    fn only_long_or_negative_text_is_refused() {
        for text in ["1.5", "x", "-0", "", &"1".repeat(100)] {
            assert_eq!(number_text(text.to_owned()), Ok(text.to_owned()));
        }
        assert_eq!(number_text("1".repeat(101)), Err(Error::TooLong));
    }
}
