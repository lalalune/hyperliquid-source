//! Buffered JSON values reached from JsonRpcError.data (node #115, 0x16fd260).
#![forbid(unsafe_code)]
#[path = "error_body.rs"]
pub mod body;
use body::{message::Message, Value};

pub type Slot<'a> = Value<'a, Extra<'a>>;
pub type Entries<'a> = &'a [(Slot<'a>, Slot<'a>)];

pub enum Extra<'a> {
    Bool(bool),
    Float32(f32),
    Float64(f64),
    Char(char),
    Newtype,
    Array(&'a [Slot<'a>]),
    Map(Entries<'a>),
}

#[derive(Debug, PartialEq)]
pub enum Data {
    Null,
    Bool(bool),
    Positive(u64),
    Negative(i64),
    Float(f64),
    String(String),
    Array(Vec<Data>),
    Object(Vec<(String, Data)>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    Bytes,
    Newtype,
    InvalidSlot,
    Map(E),
}

fn number(value: f64) -> Data {
    if value.is_finite() {
        Data::Float(value)
    } else {
        Data::Null
    }
}

fn integer<E>(p: &[u8; 16]) -> Result<Data, Error<E>> {
    let width = match p[0] {
        1 | 5 => 1,
        2 | 6 => 2,
        3 | 7 => 4,
        4 | 8 => 8,
        _ => return Err(Error::InvalidSlot),
    };
    let source = &p[width..2 * width];
    let negative = p[0] >= 5 && source[width - 1] >= 128;
    let mut bytes = [if negative { 255 } else { 0 }; 8];
    bytes[..width].copy_from_slice(source);
    Ok(if negative {
        Data::Negative(i64::from_le_bytes(bytes))
    } else {
        Data::Positive(u64::from_le_bytes(bytes))
    })
}

/// Unlike the enclosing optional field, nested None and Unit yield JSON null.
pub fn convert<'a, E>(
    mut slot: &'a Slot<'a>,
    map: &mut impl FnMut(Entries<'a>) -> Result<Data, E>,
) -> Result<Data, Error<E>> {
    while let Value::Some(inner) = slot {
        slot = inner;
    }
    Ok(match slot {
        Value::Some(_) => unreachable!(),
        Value::None | Value::Unit => Data::Null,
        Value::Integer(p) => return integer(p),
        Value::Text(Message::String(s)) => Data::String((*s).clone()),
        Value::Text(Message::Str(s)) => Data::String((*s).to_owned()),
        Value::Text(Message::Bytes(_) | Message::ByteBuf(_)) => return Err(Error::Bytes),
        Value::Text(Message::Other) => return Err(Error::InvalidSlot),
        Value::Opaque(extra) => match extra {
            Extra::Bool(b) => Data::Bool(*b),
            Extra::Float32(x) => number(f64::from(*x)),
            Extra::Float64(x) => number(*x),
            Extra::Char(c) => Data::String(c.to_string()),
            Extra::Newtype => return Err(Error::Newtype),
            Extra::Array(items) => Data::Array(
                items
                    .iter()
                    .map(|v| convert(v, map))
                    .collect::<Result<_, _>>()?,
            ),
            Extra::Map(entries) => map(entries).map_err(Error::Map)?,
        },
    })
}

pub fn decode_body<'a, E>(
    input: body::Input<'a, Extra<'a>>,
    mut map: impl FnMut(Entries<'a>) -> Result<Data, E>,
) -> Result<body::Body<Data>, body::Failure<'a, Error<E>>> {
    body::decode(input, |slot| convert(slot, &mut map))
}
