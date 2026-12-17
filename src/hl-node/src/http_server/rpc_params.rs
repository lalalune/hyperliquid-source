//! Parameter and failure handling for `eth_sendRawTransaction` and
//! `eth_getLogs`. Raw transactions follow `RE-011-evm-raw-forward-115`; the
//! filter limits follow `RE-011-evm-permit-routing-115` (`0x2a2cb70`).

use std::fmt;

use evm_rpc::{
    ForwardError, ForwardErrorKind, JSONRPC_INVALID_PARAMS, JSONRPC_SERVER_ERROR,
    LOG_FILTER_LIMIT_ERROR, MAX_FILTER_ITEMS, decode_raw_tx_hex, forward_url_for_selector, parse_number_text,
    validate_log_filter_limits,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RpcError {
    MissingParams,
    InvalidParams,
    FilterLimit,
    Forward(ForwardError),
    /// The request needs EVM state that this engine does not hold. The message
    /// is local to the reconstruction, not a recovered #115 reply.
    Unavailable(&'static str),
    RateLimited,
}

impl RpcError {
    pub(super) fn response(&self, id: &str) -> String {
        let (code, data) = match self {
            Self::MissingParams => (JSONRPC_INVALID_PARAMS, r#","data":"No more params""#),
            Self::InvalidParams | Self::FilterLimit => (JSONRPC_INVALID_PARAMS, ""),
            Self::Forward(error) => (error.jsonrpc_code, ""),
            Self::Unavailable(_) | Self::RateLimited => (JSONRPC_SERVER_ERROR, ""),
        };
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{code},"message":"{self}"{data}}}}}"#
        )
    }
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingParams | Self::InvalidParams => f.write_str("Invalid params"),
            Self::FilterLimit => write!(f, "{LOG_FILTER_LIMIT_ERROR} {MAX_FILTER_ITEMS}"),
            Self::Forward(error) => f.write_str(error.message()),
            Self::Unavailable(method) => {
                write!(f, "{method} requires EVM state that is not loaded")
            }
            Self::RateLimited => f.write_str("rate limited"),
        }
    }
}

/// Select the first positional value or the named member, as the outer poll
/// does before both paths meet at `0x1702c60`.
fn first_param(raw: Option<&[u8]>, name: &str) -> Result<Value, RpcError> {
    let raw = raw.ok_or(RpcError::MissingParams)?;
    match serde_json::from_slice(raw).map_err(|_| RpcError::InvalidParams)? {
        Value::Array(items) => items.into_iter().next().ok_or(RpcError::MissingParams),
        Value::Object(mut fields) => fields.remove(name).ok_or(RpcError::InvalidParams),
        _ => Err(RpcError::InvalidParams),
    }
}

/// A positional string. Missing and null values count as absent.
pub(super) fn nth_string(raw: Option<&[u8]>, index: usize) -> Result<Option<String>, RpcError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let items: Vec<Value> = serde_json::from_slice(raw).map_err(|_| RpcError::InvalidParams)?;
    match items.into_iter().nth(index) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(RpcError::InvalidParams),
    }
}

/// The height named by a block tag, or `None` for the latest block.
pub(super) fn block_number(text: &str) -> Result<Option<u64>, RpcError> {
    parse_number_text(text).map(|selector| selector.number).map_err(|_| RpcError::InvalidParams)
}

/// A storage slot may omit leading zeros.
pub(super) fn storage_slot(text: &str) -> Result<[u8; 32], RpcError> {
    let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
    digits
        .filter(|digits| !digits.is_empty() && digits.len() <= 64)
        .and_then(|digits| crate::engine::parse_hex_32(&format!("{digits:0>64}")))
        .ok_or(RpcError::InvalidParams)
}

/// Repeated `bytes` members are an error in #115. A JSON map would keep the last.
#[derive(Deserialize)]
struct NamedBytes {
    bytes: Value,
}

fn raw_transaction(raw: Option<&[u8]>) -> Result<Vec<u8>, RpcError> {
    let value = match raw {
        Some([b'{', ..]) => {
            serde_json::from_slice::<NamedBytes>(raw.unwrap_or_default())
                .map_err(|_| RpcError::InvalidParams)?
                .bytes
        }
        _ => first_param(raw, "bytes")?,
    };
    match value {
        Value::String(text) => {
            decode_raw_tx_hex(text.as_bytes()).map_err(|_| RpcError::InvalidParams)
        }
        Value::Array(items) => items
            .iter()
            .map(|item| item.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect::<Option<_>>()
            .ok_or(RpcError::InvalidParams),
        _ => Err(RpcError::InvalidParams),
    }
}

/// #115 never executes a raw transaction locally: it posts the bytes to the
/// chain's public RPC. That transport is disabled here, so an admitted
/// transaction ends in the target's send failure and never in a hash.
pub(super) fn send_raw_transaction(raw: Option<&[u8]>, selector: u8) -> RpcError {
    if let Err(error) = raw_transaction(raw) {
        return error;
    }
    RpcError::Forward(match forward_url_for_selector(selector) {
        Err(error) => error,
        Ok(_) => ForwardError::new(ForwardErrorKind::UnableToSend),
    })
}

fn one_or_many(value: Option<&Value>) -> Result<usize, RpcError> {
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(Value::String(_)) => Ok(1),
        Some(Value::Array(items)) => Ok(items.len()),
        Some(_) => Err(RpcError::InvalidParams),
    }
}

pub(super) fn check_log_filter(raw: Option<&[u8]>) -> Result<(), RpcError> {
    let filter = first_param(raw, "filter")?;
    let filter = filter.as_object().ok_or(RpcError::InvalidParams)?;
    let addresses = one_or_many(filter.get("address"))?;
    let mut topics = [0; 4];
    match filter.get("topics") {
        None | Some(Value::Null) => {}
        Some(Value::Array(slots)) if slots.len() <= topics.len() => {
            for (count, slot) in topics.iter_mut().zip(slots) {
                *count = one_or_many(Some(slot))?;
            }
        }
        Some(_) => return Err(RpcError::InvalidParams),
    }
    if validate_log_filter_limits(addresses, topics) {
        Ok(())
    } else {
        Err(RpcError::FilterLimit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send(raw: &str, selector: u8) -> RpcError {
        send_raw_transaction(Some(raw.as_bytes()), selector)
    }

    #[test]
    fn admitted_transactions_end_in_the_chain_specific_forward_failure() {
        for raw in [
            r#"["0xdeadbeef"]"#,
            r#"["DEADbeef"]"#,
            r#"[[222,173,190,239]]"#,
            r#"{"other":1,"bytes":"0xdeadbeef"}"#,
            r#"["0x"]"#,
        ] {
            for (selector, kind) in [
                (0, ForwardErrorKind::UnsupportedChain),
                (1, ForwardErrorKind::UnsupportedChain),
                (2, ForwardErrorKind::UnableToSend),
                (3, ForwardErrorKind::UnableToSend),
            ] {
                assert_eq!(send(raw, selector), RpcError::Forward(ForwardError::new(kind)), "{raw}");
            }
        }
    }

    #[test]
    fn malformed_transactions_stop_before_chain_selection() {
        assert_eq!(send("[]", 0), RpcError::MissingParams);
        assert_eq!(send_raw_transaction(None, 0), RpcError::MissingParams);
        for raw in [
            r#"["0x0"]"#,
            r#"["0Xdead"]"#,
            r#"["0xzz"]"#,
            "[[256]]",
            "[[-1]]",
            "[7]",
            "[null]",
            "{}",
            r#"{"bytes":"0x00","bytes":"0x01"}"#,
            "\"0x00\"",
        ] {
            assert_eq!(send(raw, 0), RpcError::InvalidParams, "{raw}");
        }
    }

    #[test]
    fn each_log_filter_position_has_its_own_thousand_item_limit() {
        let many = |n: usize| format!("[{}]", vec![r#""0x00""#; n].join(","));
        let check = |raw: String| check_log_filter(Some(raw.as_bytes()));
        assert_eq!(check(format!(r#"[{{"address":{}}}]"#, many(1000))), Ok(()));
        assert_eq!(
            check(format!(r#"[{{"address":{}}}]"#, many(1001))),
            Err(RpcError::FilterLimit)
        );
        for slot in 0..4 {
            let filter = |n| {
                let mut slots = vec!["null".to_owned(); 4];
                slots[slot] = many(n);
                format!(r#"[{{"topics":[{}]}}]"#, slots.join(","))
            };
            assert_eq!(check(filter(1000)), Ok(()));
            assert_eq!(check(filter(1001)), Err(RpcError::FilterLimit));
        }
        assert_eq!(check(r#"[{"topics":[[],[],[],[],[]]}]"#.into()), Err(RpcError::InvalidParams));
        assert_eq!(check("[]".into()), Err(RpcError::MissingParams));
        assert_eq!(
            RpcError::FilterLimit.to_string(),
            "query exceeds max addresses or topics per position 1000"
        );
    }
}
