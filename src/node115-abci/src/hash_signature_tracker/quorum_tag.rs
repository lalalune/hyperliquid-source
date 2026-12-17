//! The two QuorumStatus variant identifiers in the #115 RMP decoder.
//! This visitor stops before payload decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuorumTag {
    Quorum,
    NoQuorum,
}

const VARIANTS: &[&str] = &["Q", "N"];

impl QuorumTag {
    pub fn from_str_with<E>(
        name: &str,
        unknown: impl FnOnce(&str, &'static [&'static str]) -> E,
    ) -> Result<Self, E> {
        match name {
            "Q" => Ok(Self::Quorum),
            "N" => Ok(Self::NoQuorum),
            _ => Err(unknown(name, VARIANTS)),
        }
    }

    pub fn from_bytes_with<E>(
        name: &[u8],
        unknown: impl FnOnce(&str, &'static [&'static str]) -> E,
    ) -> Result<Self, E> {
        match name {
            b"Q" => Ok(Self::Quorum),
            b"N" => Ok(Self::NoQuorum),
            _ => Err(unknown(&String::from_utf8_lossy(name), VARIANTS)),
        }
    }
}
