#![forbid(unsafe_code)]
//! Number parsers that the three #115 `VoteGlobalAction` executors call.
use ext::{parse_decimal, parse_number, Error, Unvalidated};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 0x28d8ad0, 0x53a2970
#[inline(never)]
fn checked_number(text: Unvalidated) -> Result<f64, Error> {
    parse_number(text.number()?)
}

/// 0x28d8c30, 0x53a2ad0: zero clears the setting.
#[inline(never)]
fn number_or_none(text: Unvalidated) -> Result<Option<f64>, Error> {
    let value = parse_number(text.number()?)?;
    Ok((value != 0.0).then_some(value))
}

/// 0x28d8e40, 0x53a2ce0
#[inline(never)]
fn short_decimal(text: Unvalidated) -> Result<f64, Error> {
    decimal(text.short()?)
}

fn decimal(text: String) -> Result<f64, Error> {
    parse_decimal(&text)?.to_f64().ok_or(Error::NotANumber)
}

fn argument() -> Unvalidated {
    Unvalidated(std::env::args().nth(black_box(1)).unwrap_or_default())
}

// Two calls each, so that the functions stay private and are not inlined or specialized.
fn main() {
    let _ = black_box(ext::Triple::try_from(argument().0).map(|t| t.n));
    for _ in 0..black_box(1) {
        let _ = black_box(checked_number(argument()));
        let _ = black_box(number_or_none(argument()));
        let _ = black_box(short_decimal(argument()));
    }
    let _ = black_box(checked_number(argument()));
    let _ = black_box(number_or_none(argument()));
    let _ = black_box(short_decimal(argument()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(value: &str) -> Unvalidated {
        Unvalidated(value.to_owned())
    }

    #[test]
    fn numbers_are_parsed() {
        assert_eq!(checked_number(text("12.5")), Ok(12.5));
        assert_eq!(short_decimal(text("0.25")), Ok(0.25));
        assert_eq!(number_or_none(text("3")), Ok(Some(3.0)));
    }

    #[test]
    fn only_the_optional_number_treats_zero_as_absent() {
        assert_eq!(number_or_none(text("0.00")), Ok(None));
        assert_eq!(checked_number(text("0.00")), Ok(0.0));
        assert_eq!(short_decimal(text("0.00")), Ok(0.0));
    }

    #[test]
    fn length_limit_is_100_bytes() {
        let long = |n: usize| format!("1.{}", "0".repeat(n - 2));
        assert_eq!(checked_number(text(&long(101))), Err(Error::TooLong));
        assert_eq!(number_or_none(text(&long(101))), Err(Error::TooLong));
        assert_eq!(short_decimal(text(&long(101))), Err(Error::TooLong));
        assert_ne!(short_decimal(text(&long(100))), Err(Error::TooLong));
    }

    #[test]
    fn a_decimal_without_a_float_value_is_error_0xaf() {
        let deep = format!("0.{}1", "0".repeat(28));
        assert_eq!(short_decimal(text(&deep)), Err(Error::NotANumber));
        // 0x41d5960 lets this text through; only the stand-in for parse_number is left to read it.
        assert_eq!(ext::check_number(&deep), Ok(()));
    }

    #[test]
    fn parse_errors_keep_their_payload() {
        assert_eq!(short_decimal(text("x")), Err(Error::Text0("x".into())));
        assert_eq!(number_or_none(text("x")), Err(Error::Text0("x".into())));
    }
}
