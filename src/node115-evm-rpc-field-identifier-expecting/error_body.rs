//! Normal returns from the buffered JsonRpcError visitor at node #115 0x16fe920.
#![forbid(unsafe_code)]

#[path = "error_code.rs"]
pub mod error_code;
#[path = "keys.rs"]
pub mod keys;
#[path = "message.rs"]
pub mod message;

use error_code::{decode_code, Rejection};
use keys::{Field, Key, Schema};
use message::{Message, MessageError};

/// Resolved buffered values. Integer contains a prefix with tag 1 through 8.
/// Opaque retains caller-specific input for the external data decoder.
pub enum Value<'a, T> {
    Integer([u8; 16]),
    Text(Message<'a>),
    None,
    Unit,
    Some(&'a Self),
    Opaque(T),
}

pub enum Input<'a, T> {
    Sequence(&'a [Value<'a, T>]),
    Map(&'a [(Key<'a>, Value<'a, T>)]),
    Other,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Body<D> {
    pub message: String,
    pub data: Option<D>,
    pub code: i32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure<'a, E> {
    InvalidType,
    InvalidKey,
    Length(usize),
    Duplicate(Field),
    Missing(Field),
    Code(Rejection),
    Message(MessageError<'a>),
    Data(E),
}

pub fn decode<'a, T, D, E>(
    input: Input<'a, T>,
    mut data_decoder: impl FnMut(&'a Value<'a, T>) -> Result<D, E>,
) -> Result<Body<D>, Failure<'a, E>> {
    let mut code = None;
    let mut message = None;
    let mut data = None;
    let mut visit = |field, value: &'a Value<'a, T>| {
        match field {
            Field::Code => {
                if code.is_some() {
                    return Err(Failure::Duplicate(field));
                }
                let Value::Integer(slot) = value else {
                    return Err(Failure::Code(Rejection::InvalidType));
                };
                code = Some(decode_code(slot).map_err(Failure::Code)?);
            }
            Field::Message => {
                if message.is_some() {
                    return Err(Failure::Duplicate(field));
                }
                let Value::Text(text) = value else {
                    return Err(Failure::Message(MessageError::InvalidType));
                };
                message = Some(text.decode().map_err(Failure::Message)?);
            }
            Field::Data => {
                if data.is_some() {
                    return Err(Failure::Duplicate(field));
                }
                // An explicit absent value still consumes the field.
                data = Some(match value {
                    Value::None | Value::Unit => None,
                    Value::Some(inner) => Some(data_decoder(inner).map_err(Failure::Data)?),
                    other => Some(data_decoder(other).map_err(Failure::Data)?),
                });
            }
            Field::Ignore => (),
            _ => return Err(Failure::InvalidKey),
        }
        Ok(())
    };
    match input {
        Input::Sequence(items) => {
            for (field, item) in [Field::Code, Field::Message, Field::Data]
                .into_iter()
                .zip(items)
            {
                visit(field, item)?;
            }
            if !(2..=3).contains(&items.len()) {
                return Err(Failure::Length(items.len()));
            }
        }
        Input::Map(entries) => {
            for (key, value) in entries {
                visit(Schema::ErrorBody.identify(*key), value)?;
            }
        }
        Input::Other => return Err(Failure::InvalidType),
    }
    Ok(Body {
        code: code.ok_or(Failure::Missing(Field::Code))?,
        message: message.ok_or(Failure::Missing(Field::Message))?,
        data: data.flatten(),
    })
}
