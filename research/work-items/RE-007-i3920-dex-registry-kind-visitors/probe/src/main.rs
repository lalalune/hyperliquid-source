#![forbid(unsafe_code)]
use rmp_serde::decode::Error;
use serde::de::Error as _;

#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Main,
    Hip3,
}

#[inline(never)]
pub fn variant(s: &str) -> Result<Kind, Error> {
    match s {
        "Main" => Ok(Kind::Main),
        "Hip3" => Ok(Kind::Hip3),
        _ => Err(Error::unknown_variant(s, &["Main", "Hip3"])),
    }
}

fn main() {
    std::hint::black_box((
        variant as fn(&str) -> Result<Kind, Error>,
        Error::unknown_variant as fn(&str, &'static [&'static str]) -> Error,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_names() {
        assert_eq!(variant("Main").unwrap(), Kind::Main);
        assert_eq!(variant("Hip3").unwrap(), Kind::Hip3);
    }
    #[test]
    fn unknown_names_report_both_alternatives() {
        for name in ["", "Mai", "Main\0", "HIP3", "Hip4", "main", "Hipé"] {
            let error = variant(name).unwrap_err();
            assert!(matches!(error, Error::Syntax(_)));
            assert_eq!(
                error.to_string(),
                format!("unknown variant `{name}`, expected `Main` or `Hip3`")
            );
        }
    }
}
