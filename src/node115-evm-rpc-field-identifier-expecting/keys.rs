//! Buffered map keys in node #115's JsonRpcResult candidates and nested error.
//! Tag numbers describe captured content, not JSON wire tokens.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug)]
pub enum Schema {
    Success,
    Failure,
    ErrorBody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Result,
    Error,
    Code,
    Message,
    Data,
    Ignore,
    InvalidType,
}

/// The caller exposes the payload for the active tag. No raw pointer access.
#[derive(Clone, Copy)]
pub struct Key<'a> {
    pub tag: u8,
    pub byte: u8,
    pub word: u64,
    pub bytes: &'a [u8],
}

impl Schema {
    pub fn identify(self, key: Key<'_>) -> Field {
        use Field::*;
        let fields: &[(Field, &[u8])] = match self {
            Self::Success => &[(Result, b"result")],
            Self::Failure => &[(Error, b"error")],
            Self::ErrorBody => &[(Code, b"code"), (Message, b"message"), (Data, b"data")],
        };
        let index = match key.tag {
            1 => u64::from(key.byte),
            4 => key.word,
            12..=15 => {
                return fields
                    .iter()
                    .find(|(_, name)| *name == key.bytes)
                    .map_or(Ignore, |pair| pair.0)
            }
            _ => return InvalidType,
        };
        usize::try_from(index)
            .ok()
            .and_then(|i| fields.get(i))
            .map_or(Ignore, |pair| pair.0)
    }
}
