#![forbid(unsafe_code)]
//! check_number (0x41d5960, matched) and a stand-in for parse_number (0x421e630).
use std::hint::black_box;
pub use dec::{parse_decimal, Decimal, Error, MAX_TEXT, Nested};

fn may_unwind() {
    if black_box(false) {
        panic!("callee");
    }
}

/// Text from the action that has not been checked.
pub struct Unvalidated(pub String);

impl Unvalidated {
    /// The text, if `check_number` accepts it.
    pub fn number(self) -> Result<String, Error> {
        check_number(&self.0)?;
        Ok(self.0)
    }

    /// The text, if it has at most 100 bytes.
    pub fn short(self) -> Result<String, Error> {
        if self.0.len() <= MAX_TEXT {
            return Ok(self.0);
        }
        Err(Error::TooLong)
    }
}

fn number(text: &str) -> Result<f64, Error> {
    parse_decimal(text)?.to_f64().ok_or(Error::NotANumber)
}

/// 0x41d5960. Only text over 100 bytes (0x158) and a negative number (0x154) are refused; text that
/// does not parse, or whose decimal has no float value, passes, and its error is released.
#[inline(never)]
pub fn check_number(text: &String) -> Result<(), Error> {
    if text.len() > MAX_TEXT {
        return Err(Error::TooLong);
    }
    if number(text).is_ok_and(|value| value < 0.0) {
        return Err(Error::Negative);
    }
    Ok(())
}

/// 0x421e630.
#[inline(never)]
pub fn parse_number(text: String) -> Result<f64, Error> {
    let value = number(&text)?;
    (value.is_finite() && value >= 0.0).then_some(value).ok_or(Error::Negative)
}

pub use dec::{parse_addr, Addr};
pub struct Triple {
    pub n: u64,
    pub a: Addr,
    pub b: Addr,
}
impl TryFrom<String> for Triple {
    type Error = Error;
    #[inline(never)]
    fn try_from(s: String) -> Result<Self, Error> {
        let parts: Vec<&str> = s.split('-').collect();
        let [n, a, b] = parts[..] else {
            return Err(Error::Parts);
        };
        let n = n.parse().map_err(|_| Error::Negative)?;
        let a = parse_addr(a).map_err(|_| Error::BadAddress)?;
        let b = parse_addr(b).map_err(|_| Error::BadAddress)?;
        Ok(Triple { n, a, b })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_long_or_negative_text_is_refused() {
        assert_eq!(check_number(&"1.5".into()), Ok(()));
        assert_eq!(check_number(&"x".into()), Ok(()));
        assert_eq!(check_number(&"1".repeat(101)), Err(Error::TooLong));
        assert_eq!(check_number(&"1".repeat(100)), Ok(()));
    }
}
