//! JSON-RPC error object helpers matching node #115
//! `z_forks/reth-rpc-server-types/src/result.rs` (`0x5bda990..0x5bdaabd`).

use std::fmt;

/// JSON-RPC 2.0 standard error code: Invalid params (`-32602`).
pub const INVALID_PARAMS_CODE: i32 = -32602;
/// JSON-RPC 2.0 standard error code: Method not found (`-32601`).
pub const METHOD_NOT_FOUND_CODE: i32 = -32601;
/// JSON-RPC 2.0 standard error code: Internal error (`-32603`).
pub const INTERNAL_ERROR_CODE: i32 = -32603;

/// Validated raw JSON text fragment (equivalent to `Box<serde_json::value::RawValue>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawJsonValue(Box<str>);

impl RawJsonValue {
    #[inline]
    pub fn get(&self) -> &str {
        &self.0
    }
}

/// Owned JSON-RPC 2.0 error object (`code`, `message`, optional raw JSON `data`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorObjectOwned {
    code: i32,
    message: String,
    data: Option<RawJsonValue>,
}

impl ErrorObjectOwned {
    #[inline]
    pub fn owned(code: i32, message: String, data: Option<RawJsonValue>) -> Self {
        Self {
            code,
            message,
            data,
        }
    }

    #[inline]
    pub const fn code(&self) -> i32 {
        self.code
    }

    #[inline]
    pub fn message(&self) -> &str {
        &self.message
    }

    #[inline]
    pub fn data(&self) -> Option<&RawJsonValue> {
        self.data.as_ref()
    }
}

impl fmt::Display for ErrorObjectOwned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RPC error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for ErrorObjectOwned {}

/// Result alias for RPC handlers returning [`ErrorObjectOwned`].
pub type RpcResult<T> = Result<T, ErrorObjectOwned>;

/// Encodes `bytes` as a lowercase `0x`-prefixed hexadecimal string.
pub fn encode_prefixed(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Serializes a Rust string as a quoted JSON string raw value.
pub fn to_raw_value(s: &str) -> Result<RawJsonValue, fmt::Error> {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write as _;
                write!(&mut out, "\\u{:04x}", c as u32)?;
            }
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(RawJsonValue(out.into_boxed_str()))
}

/// Constructs an [`ErrorObjectOwned`], hex-encoding optional `data` into a JSON string.
///
/// Matches `#115` `0x5bda990..0x5bdaabd` (`src/result.rs:143:18`), including the
/// `"serializing String can't fail"` expect contract.
pub fn rpc_err<M: Into<String>>(code: i32, msg: M, data: Option<&[u8]>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(
        code,
        msg.into(),
        data.map(|data| {
            to_raw_value(&encode_prefixed(data)).expect("serializing String can't fail")
        }),
    )
}

/// Constructs a JSON-RPC `-32603` internal error with no data payload.
pub fn internal_rpc_err<M: Into<String>>(msg: M) -> ErrorObjectOwned {
    rpc_err(INTERNAL_ERROR_CODE, msg, None)
}

/// Constructs a JSON-RPC `-32602` invalid-params error with no data payload.
pub fn invalid_params_rpc_err<M: Into<String>>(msg: M) -> ErrorObjectOwned {
    rpc_err(INVALID_PARAMS_CODE, msg, None)
}

/// Constructs a JSON-RPC `-32601` method-not-found error with no data payload.
pub fn method_not_found_rpc_err<M: Into<String>>(msg: M) -> ErrorObjectOwned {
    rpc_err(METHOD_NOT_FOUND_CODE, msg, None)
}

/// Maps any displayable error into a JSON-RPC internal error.
pub fn to_rpc_result<T, E: fmt::Display>(res: Result<T, E>) -> RpcResult<T> {
    res.map_err(|err| internal_rpc_err(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_err_without_data() {
        let err = rpc_err(-32000, "execution reverted", None);
        assert_eq!(err.code(), -32000);
        assert_eq!(err.message(), "execution reverted");
        assert!(err.data().is_none());
    }

    #[test]
    fn rpc_err_with_hex_data_matches_node115_format() {
        let err = rpc_err(3, "execution reverted", Some(&[0x08, 0xc3, 0x79, 0xa0]));
        assert_eq!(err.code(), 3);
        assert_eq!(err.message(), "execution reverted");
        assert_eq!(err.data().unwrap().get(), "\"0x08c379a0\"");
    }

    #[test]
    fn rpc_err_empty_data_encodes_as_0x() {
        let err = rpc_err(3, "revert", Some(&[]));
        assert_eq!(err.data().unwrap().get(), "\"0x\"");
    }

    #[test]
    fn raw_value_uses_short_escapes_between_unicode_controls() {
        let raw = to_raw_value("\x07\x08\x0b\x0c\x0e").unwrap();
        assert_eq!(raw.get(), r#""\u0007\b\u000b\f\u000e""#);
    }

    #[test]
    fn standard_helpers_and_to_raw_value_escaping() {
        assert_eq!(internal_rpc_err("boom").code(), INTERNAL_ERROR_CODE);
        assert_eq!(invalid_params_rpc_err("bad").code(), INVALID_PARAMS_CODE);
        assert_eq!(method_not_found_rpc_err("nope").code(), METHOD_NOT_FOUND_CODE);
        assert_eq!(to_raw_value("a\"b\\c\n").unwrap().get(), "\"a\\\"b\\\\c\\n\"");
        let ok: RpcResult<u64> = to_rpc_result::<u64, &str>(Ok(42));
        assert_eq!(ok.unwrap(), 42);
        let bad: RpcResult<u64> = to_rpc_result(Err("disk full"));
        assert_eq!(bad.unwrap_err().message(), "disk full");
    }
}
