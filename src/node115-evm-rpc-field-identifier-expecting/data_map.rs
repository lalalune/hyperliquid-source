//! Object visitor for node #115 buffered error data, 0x16b5100.
#![forbid(unsafe_code)]
#[path = "data.rs"]
pub mod data;
use data::{
    body::{
        self,
        message::{Message, MessageError},
        Value,
    },
    Data, Entries, Error, Extra,
};

const RAW: &str = "$serde_json::private::RawValue";

#[derive(Debug, PartialEq, Eq)]
pub enum MapError<E> {
    FirstKey,
    LaterKeyType,
    LaterKeyBytes,
    RawType,
    Raw(E),
    Trailing(usize),
    Bytes,
    Newtype,
    InvalidSlot,
}

fn strict_text<'a>(value: &'a data::Slot<'a>) -> Option<&'a str> {
    match value {
        Value::Text(Message::String(s)) => Some(s.as_str()),
        Value::Text(Message::Str(s)) => Some(s),
        _ => None,
    }
}

/// Only the first key may select the raw JSON parser. The outer converter
/// checks for leftover pairs after a successful parse.
pub fn object<'a, E>(
    entries: Entries<'a>,
    parse: &mut impl FnMut(&str) -> Result<Data, E>,
) -> Result<Data, MapError<E>> {
    let mut fields: Vec<(String, Data)> = Vec::new();
    for (i, (key, value)) in entries.iter().enumerate() {
        let name = if i == 0 {
            let first = strict_text(key).ok_or(MapError::FirstKey)?;
            if first == RAW {
                let json = strict_text(value).ok_or(MapError::RawType)?;
                let parsed = parse(json).map_err(MapError::Raw)?;
                if entries.len() != 1 {
                    return Err(MapError::Trailing(entries.len()));
                }
                return Ok(parsed);
            }
            first.to_owned()
        } else {
            let Value::Text(text) = key else {
                return Err(MapError::LaterKeyType);
            };
            text.decode().map_err(|e| match e {
                MessageError::InvalidType => MapError::LaterKeyType,
                MessageError::InvalidBytes(_) => MapError::LaterKeyBytes,
            })?
        };
        let decoded =
            data::convert(value, &mut |pairs| object(pairs, parse)).map_err(|e| match e {
                Error::Bytes => MapError::Bytes,
                Error::Newtype => MapError::Newtype,
                Error::InvalidSlot => MapError::InvalidSlot,
                Error::Map(inner) => inner,
            })?;
        if let Some((_, old)) = fields.iter_mut().find(|(k, _)| k == &name) {
            *old = decoded;
        } else {
            fields.push((name, decoded));
        }
    }
    Ok(Data::Object(fields))
}

pub fn decode<'a, E>(
    input: body::Input<'a, Extra<'a>>,
    mut parse: impl FnMut(&str) -> Result<Data, E>,
) -> Result<body::Body<Data>, body::Failure<'a, Error<MapError<E>>>> {
    data::decode_body(input, |entries| object(entries, &mut parse))
}
