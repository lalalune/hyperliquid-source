#![forbid(unsafe_code)]
use serde::Serialize;
use std::borrow::Cow;

#[derive(Serialize)]
pub enum EvmKind {
    Normal,
    Fallback,
}

#[repr(u32)]
pub enum RpcCode {
    ParseError,
    Custom1,
    InvalidRequest,
    MethodNotFound,
    Custom2,
    InvalidParams,
    InternalError,
    ServerError(i32),
}

impl Serialize for RpcCode {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let code: i32 = match *self {
            RpcCode::ParseError => -32700,
            RpcCode::Custom1 => -32007,
            RpcCode::InvalidRequest => -32600,
            RpcCode::MethodNotFound => -32601,
            RpcCode::Custom2 => -32009,
            RpcCode::InvalidParams => -32602,
            RpcCode::InternalError => -32603,
            RpcCode::ServerError(c) => c,
        };
        s.serialize_i32(code)
    }
}

#[repr(u32)]
pub enum OptRaw<'a> {
    Borrowed(&'a serde_json::value::RawValue),
    Owned(Box<serde_json::value::RawValue>),
    None,
}

impl<'a> Serialize for OptRaw<'a> {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            OptRaw::None => s.serialize_none(),
            OptRaw::Borrowed(v) => v.serialize(s),
            OptRaw::Owned(v) => v.serialize(s),
        }
    }
}

pub struct OptCow<'a>(pub Option<Cow<'a, serde_json::value::RawValue>>);

impl<'a> Serialize for OptCow<'a> {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            Some(v) => v.serialize(s),
            None => s.serialize_none(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::ser::{SerializeMap, Serializer};

    #[test]
    fn opt_cow_serialize_entry_behavior() {
        let mut buf = Vec::new();
        let mut ser = serde_json::Serializer::new(&mut buf);
        let mut m = ser.serialize_map(Some(2)).unwrap();
        let none_val: OptCow<'_> = OptCow(None);
        let raw = serde_json::value::RawValue::from_string("[1,2]".to_string()).unwrap();
        let some_val: OptCow<'_> = OptCow(Some(Cow::Borrowed(raw.as_ref())));
        m.serialize_entry("a", &none_val).unwrap();
        m.serialize_entry("b", &some_val).unwrap();
        m.end().unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), r#"{"a":null,"b":[1,2]}"#);
    }
}
