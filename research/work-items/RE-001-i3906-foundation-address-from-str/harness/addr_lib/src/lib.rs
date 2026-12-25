#![forbid(unsafe_code)]

use anyhow::{anyhow, Error, Result};
use hex_iter::H160;
use node115_base::limited_display::LimitedDisplay;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address(pub H160);

#[inline(never)]
pub fn keep_anyhow_str(msg: &'static str) -> Error {
    Error::msg(msg)
}

impl FromStr for Address {
    type Err = Error;

    #[inline(never)]
    fn from_str(s: &str) -> Result<Self> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        if s.len() < 40 {
            return Err(Error::msg(format!(
                "{}",
                LimitedDisplay(format_args!("string too short to be Address"))
            )));
        }
        let split = s.len() - 40;
        if !s
            .get(..split)
            .ok_or_else(|| anyhow!("invalid Address"))?
            .chars()
            .all(|c| c == '0')
        {
            return Err(Error::msg(format!(
                "{}",
                LimitedDisplay(format_args!(
                    "leading characters of Address string must be '0'"
                ))
            )));
        }
        let rest = s.get(split..).ok_or_else(|| anyhow!("invalid Address"))?;
        Ok(Address(H160::from_str(rest)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_prefixed_and_zero_padded_addresses() {
        let expected = Address(H160([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
            0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0,
        ]));
        let raw = "0123456789abcdef102030405060708090a0b0c0";
        assert_eq!(Address::from_str(raw).unwrap(), expected);
        assert_eq!(Address::from_str(&format!("0x{raw}")).unwrap(), expected);
        assert_eq!(
            Address::from_str(&format!("0x000000000000000000000000{raw}")).unwrap(),
            expected
        );
    }

    #[test]
    fn rejects_short_strings_with_node115_message() {
        for bad in ["", "0", "0x", "0x1234", &"a".repeat(39), &format!("0x{}", "a".repeat(39))] {
            let err = Address::from_str(bad).unwrap_err();
            assert_eq!(err.to_string(), "string too short to be Address");
        }
    }

    #[test]
    fn rejects_non_zero_leading_padding() {
        let bad = format!("0x0001{}", "a".repeat(40));
        let err = Address::from_str(&bad).unwrap_err();
        assert_eq!(
            err.to_string(),
            "leading characters of Address string must be '0'"
        );
    }

    #[test]
    fn rejects_non_char_boundary_split_as_invalid_address() {
        // 3-byte UTF-8 char '€' placed so that len - 40 lands inside its continuation bytes.
        let bad = format!("€{}", "a".repeat(39));
        assert_eq!(bad.len(), 42);
        let err = Address::from_str(&bad).unwrap_err();
        assert_eq!(err.to_string(), "invalid Address");
    }

    #[test]
    fn rejects_invalid_hex_digits_and_nested_0x_prefix() {
        let bad_hex = format!("0x{}zz", "0".repeat(38));
        assert!(Address::from_str(&bad_hex).is_err());

        // Inner H160::from_str strips an extra "0x" from the 40-byte tail, leaving 38 hex chars -> InvalidHexLength.
        let nested = format!("0x000x{}", "1".repeat(38));
        assert!(Address::from_str(&nested).is_err());
    }
}
