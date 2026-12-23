//! JSON-RPC 2.0 error code as jsonrpsee-types writes it (node 115 0x2f1ddc0), MIT reimplementation.
use serde::ser::{Serialize, SerializeMap, Serializer};
use std::hint::black_box;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    ParseError,
    OversizedRequest,
    InvalidRequest,
    MethodNotFound,
    ServerIsBusy,
    InvalidParams,
    InternalError,
    ServerError(i32),
}

impl ErrorCode {
    pub const fn code(&self) -> i32 {
        match *self {
            ErrorCode::ParseError => -32700,
            ErrorCode::OversizedRequest => -32007,
            ErrorCode::InvalidRequest => -32600,
            ErrorCode::MethodNotFound => -32601,
            ErrorCode::ServerIsBusy => -32009,
            ErrorCode::InvalidParams => -32602,
            ErrorCode::InternalError => -32603,
            ErrorCode::ServerError(code) => code,
        }
    }
}

impl Serialize for ErrorCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_i32(self.code())
    }
}

pub struct ErrorObject {
    pub code: ErrorCode,
    pub message: String,
}

impl Serialize for ErrorObject {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("code", &self.code)?;
        map.serialize_entry("message", &self.message)?;
        map.end()
    }
}

fn main() {
    let e = ErrorObject { code: black_box(ErrorCode::ServerError(7)), message: black_box(String::new()) };
    let mut out = Vec::new();
    serde_json::to_writer(&mut out, &e).unwrap();
    black_box(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_follow_json_rpc() {
        let all = [
            (ErrorCode::ParseError, -32700),
            (ErrorCode::OversizedRequest, -32007),
            (ErrorCode::InvalidRequest, -32600),
            (ErrorCode::MethodNotFound, -32601),
            (ErrorCode::ServerIsBusy, -32009),
            (ErrorCode::InvalidParams, -32602),
            (ErrorCode::InternalError, -32603),
            (ErrorCode::ServerError(-32000), -32000),
        ];
        for (code, want) in all {
            assert_eq!(code.code(), want);
            assert_eq!(serde_json::to_string(&code).unwrap(), want.to_string());
        }
    }

    #[test]
    fn error_object_writes_code_then_message() {
        let e = ErrorObject { code: ErrorCode::MethodNotFound, message: String::from("Method not found") };
        let want = String::from("{\"code\":-32601,\"message\":\"Method not found\"}");
        assert_eq!(serde_json::to_string(&e).unwrap(), want);
    }
}
