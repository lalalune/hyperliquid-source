//! Address from text, at 0x150d640.
use anyhow::{Result, anyhow};
use primitive_types::H160;

#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use limited_display::LimitedDisplay;

macro_rules! refuse {
    ($($arg:tt)*) => { return Err(anyhow!("{}", LimitedDisplay(format_args!($($arg)*)))) };
}

/// Hex digits of an address.
const DIGITS: usize = 40;

/// The last 40 characters are the address. What stands before them, after one
/// `0x`, must be zeros. So a padded 32-byte word is accepted too.
pub fn address_from_text(text: &str) -> Result<H160> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    if digits.len() < DIGITS {
        refuse!("string too short to be Address");
    }
    let start = digits.len() - DIGITS;
    let lead = digits.get(..start).ok_or_else(|| anyhow!("invalid Address"))?;
    if !lead.chars().all(|c| c == '0') {
        refuse!("leading characters of Address string must be '0'");
    }
    let tail = digits.get(start..).ok_or_else(|| anyhow!("invalid Address"))?;
    Ok(tail.parse::<H160>()?)
}

#[unsafe(no_mangle)]
pub static PARSE: fn(&str) -> Result<H160> = address_from_text;

#[cfg(test)]
mod tests {
    use super::*;

    const LOW: &str = "000102030405060708090a0b0c0d0e0f10111213";

    #[test]
    fn padding_prefix_and_case_are_accepted() {
        let want = H160(std::array::from_fn(|i| i as u8));
        for text in [LOW.into(), format!("0x{LOW}"), format!("0x{LOW:0>64}"), LOW.to_uppercase()] {
            assert_eq!(PARSE(&text).unwrap(), want, "{text}");
        }
    }

    #[test]
    fn refusals_have_the_texts_of_the_target_in_its_order() {
        let short = "string too short to be Address";
        let lead = "leading characters of Address string must be '0'";
        let cases = [
            (String::new(), short),
            ("0x".into(), short),
            (LOW[1..].into(), short),
            (format!("0x{}", &LOW[1..]), short),
            // Only one prefix is taken off, and only a small x.
            (format!("0x0x{LOW}"), lead),
            (format!("0X{LOW}"), lead),
            (format!("1{LOW}"), lead),
            // The length is counted in bytes. A cut inside a character comes
            // before the test of the first characters.
            (format!("1\u{e9}{}", &LOW[1..]), "invalid Address"),
            (format!("\u{e9}{LOW}"), lead),
        ];
        for (text, want) in cases {
            assert_eq!(PARSE(&text).unwrap_err().to_string(), want, "{text}");
        }
        let hex = PARSE(&LOW.replace('a', "g")).unwrap_err();
        assert!(hex.is::<<H160 as std::str::FromStr>::Err>(), "{hex}");
    }
}
