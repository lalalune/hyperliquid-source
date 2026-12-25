//! Parameter and failure handling for `eth_sendRawTransaction` and
//! `eth_getLogs`. Raw transactions follow `RE-011-evm-raw-forward-115`; the
//! filter admission follows the interpreted poll `0x2a2cb70`
//! (`RE-011-i3922-get-logs-limits`, shared with `evm_rpc::admit_log_filter`).

use std::fmt;

use evm_rpc::{
    ForwardError, ForwardErrorKind, JSONRPC_INVALID_PARAMS, JSONRPC_SERVER_ERROR, LogAdmission,
    RATE_LIMITED_CODE, decode_raw_tx_hex, forward_url_for_selector, parse_number_text,
};
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// Standard EIP-1474 / Ethereum JSON-RPC error code for EVM execution revert.
const JSONRPC_EXECUTION_REVERTED: i32 = 3;

/// Code of a transaction that #115 rejects or that halts (`0x5bdd2f0`,
/// `RE-012-i11361-simulation-errors`).
const JSONRPC_TRANSACTION_REJECTED: i32 = -32003;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RpcError {
    MissingParams,
    InvalidParams,
    /// Parameters that a decoder refuses, with its text, which #115 sends as `data`.
    RefusedParams(String),
    /// State overrides that #115 reads and then refuses to apply, with its text.
    InvalidOverride(String),
    /// An `eth_getLogs` admission error with the code and message of #115.
    Log(evm_rpc::RpcError),
    Forward(ForwardError),
    /// EVM `REVERT` during `eth_call` or `eth_estimateGas`.
    ExecutionReverted { message: String, data: Vec<u8> },
    /// Failure of a simulation with the general server code (gas limit too low or not affordable).
    Execution(String),
    /// Halt, or a transaction the caller cannot pay for.
    Rejected(String),
    /// The request needs EVM state that this engine does not hold. The message
    /// is local to the reconstruction, not a recovered #115 reply.
    Unavailable(&'static str),
    RateLimited,
}

impl RpcError {
    pub(super) fn response(&self, id: &str) -> String {
        let (code, data) = match self {
            Self::MissingParams => (JSONRPC_INVALID_PARAMS, r#","data":"No more params""#.to_string()),
            Self::InvalidParams | Self::InvalidOverride(_) => (JSONRPC_INVALID_PARAMS, String::new()),
            Self::RefusedParams(text) => {
                let text = serde_json::to_string(text).expect("string serializes to JSON");
                (JSONRPC_INVALID_PARAMS, format!(r#","data":{text}"#))
            }
            Self::Log(error) => (
                error.code,
                error
                    .data
                    .as_deref()
                    .map(|raw| format!(r#","data":{raw}"#))
                    .unwrap_or_default(),
            ),
            Self::Forward(error) => (error.jsonrpc_code, String::new()),
            Self::ExecutionReverted { data, .. } => {
                let encoded = if data.is_empty() {
                    String::new()
                } else {
                    format!(r#","data":"{}""#, evm::result_hex::format_result_bytes(data))
                };
                (JSONRPC_EXECUTION_REVERTED, encoded)
            }
            Self::RateLimited => (RATE_LIMITED_CODE, String::new()),
            Self::Rejected(_) => (JSONRPC_TRANSACTION_REJECTED, String::new()),
            Self::Execution(_) | Self::Unavailable(_) => (JSONRPC_SERVER_ERROR, String::new()),
        };
        let message = serde_json::to_string(&self.to_string()).expect("string serializes to JSON");
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":{code},"message":{message}{data}}}}}"#
        )
    }
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingParams | Self::InvalidParams | Self::RefusedParams(_) => f.write_str("Invalid params"),
            Self::Log(error) => f.write_str(&error.message),
            Self::Forward(error) => f.write_str(error.message()),
            Self::InvalidOverride(message)
            | Self::ExecutionReverted { message, .. }
            | Self::Execution(message)
            | Self::Rejected(message) => f.write_str(message),
            Self::Unavailable(method) => {
                write!(f, "{method} requires EVM state that is not loaded")
            }
            Self::RateLimited => f.write_str("rate limited"),
        }
    }
}

/// Select the first positional value or the named member, as the outer poll
/// does before both paths meet at `0x1702c60`. Rejects duplicate named members
/// (`#115` rejects repeated object keys rather than keeping the last).
fn first_param(raw: Option<&[u8]>, name: &'static str) -> Result<Value, RpcError> {
    enum Extracted {
        Missing,
        Present(Value),
    }
    struct Seed(&'static str);
    impl<'de> DeserializeSeed<'de> for Seed {
        type Value = Extracted;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            struct V(&'static str);
            impl<'de> Visitor<'de> for V {
                type Value = Extracted;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("positional array or named parameter object")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let Some(first) = seq.next_element::<Value>()? else {
                        return Ok(Extracted::Missing);
                    };
                    while seq.next_element::<IgnoredAny>()?.is_some() {}
                    Ok(Extracted::Present(first))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut found: Option<Value> = None;
                    while let Some(key) = map.next_key::<String>()? {
                        if key == self.0 {
                            if found.is_some() {
                                return Err(de::Error::duplicate_field(self.0));
                            }
                            found = Some(map.next_value()?);
                        } else {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                    found
                        .map(Extracted::Present)
                        .ok_or_else(|| de::Error::missing_field(self.0))
                }
            }
            deserializer.deserialize_any(V(self.0))
        }
    }

    let raw = raw.ok_or(RpcError::MissingParams)?;
    let mut de = serde_json::Deserializer::from_slice(raw);
    let extracted = Seed(name).deserialize(&mut de).map_err(|_| RpcError::InvalidParams)?;
    de.end().map_err(|_| RpcError::InvalidParams)?;
    match extracted {
        Extracted::Missing => Err(RpcError::MissingParams),
        Extracted::Present(value) => Ok(value),
    }
}

/// The height named by a block tag, or `None` for the latest block.
pub(super) fn block_number(text: &str) -> Result<Option<u64>, RpcError> {
    parse_number_text(text)
        .map(|selector| match selector.raw_mode {
            3 => Some(0),
            _ => selector.number,
        })
        .map_err(|_| RpcError::InvalidParams)
}

fn raw_transaction(raw: Option<&[u8]>) -> Result<Vec<u8>, RpcError> {
    let value = first_param(raw, "bytes")?;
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

/// Admit the `eth_getLogs` filter against the local head and executed EVM block hash index.
pub(super) fn log_admission_with_hash_lookup(
    raw: Option<&[u8]>,
    head: u64,
    block_by_hash: impl Fn(&[u8; 32]) -> Option<u64>,
) -> Result<(evm_rpc::JsonVal, LogAdmission), RpcError> {
    // Validate the positional/named shape as before, but take the filter
    // from a duplicate-preserving parse of the raw params: round-tripping
    // through `serde_json::Value` collapses repeated filter members
    // last-wins, so `{"fromBlock":"0x0","fromBlock":"0x5"}` was admitted
    // here while the evm-rpc handler rejects it (#18988, the #115 filter
    // visitor's duplicate-field error). `admit_log_filter` below applies
    // that check once the duplicates survive.
    let _ = first_param(raw, "filter")?;
    let text = std::str::from_utf8(raw.unwrap_or_default())
        .map_err(|_| RpcError::InvalidParams)?;
    let params = evm_rpc::parse_json(text).map_err(|_| RpcError::InvalidParams)?;
    let filter = match params {
        evm_rpc::JsonVal::Array(items) => {
            items.into_iter().next().ok_or(RpcError::MissingParams)?
        }
        evm_rpc::JsonVal::Object(fields) => {
            let mut found = None;
            for (name, value) in fields {
                if name == "filter" && found.replace(value).is_some() {
                    return Err(RpcError::InvalidParams);
                }
            }
            found.ok_or(RpcError::InvalidParams)?
        }
        _ => return Err(RpcError::InvalidParams),
    };
    let query = evm_rpc::admit_log_filter(&filter, head, block_by_hash).map_err(RpcError::Log)?;
    Ok((filter, query))
}

#[cfg(test)]
pub(super) fn log_admission(raw: Option<&[u8]>, head: u64) -> Result<LogAdmission, RpcError> {
    log_admission_with_hash_lookup(raw, head, |_| None).map(|(_, query)| query)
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
        // Distinct values: #115 counts hash-set items, so repeats count once.
        let many = |n: usize, width: usize| {
            let items: Vec<String> = (0..n).map(|k| format!(r#""0x{k:0width$x}""#)).collect();
            format!("[{}]", items.join(","))
        };
        let check = |raw: String| log_admission(Some(raw.as_bytes()), 7).map(|query| query.to_block);
        let limit = Err(RpcError::Log(evm_rpc::RpcError::new(
            JSONRPC_INVALID_PARAMS,
            "query exceeds max addresses or topics per position 1000",
        )));
        assert_eq!(check(format!(r#"[{{"address":{}}}]"#, many(1000, 40))), Ok(7));
        assert_eq!(check(format!(r#"[{{"address":{}}}]"#, many(1001, 40))), limit);
        let repeated = format!("[{}]", vec![r#""0x0000000000000000000000000000000000000001""#; 1001].join(","));
        assert_eq!(check(format!(r#"[{{"address":{repeated}}}]"#)), Ok(7));
        for slot in 0..4 {
            let filter = |n| {
                let mut slots = vec!["null".to_owned(); 4];
                slots[slot] = many(n, 64);
                format!(r#"[{{"topics":[{}]}}]"#, slots.join(","))
            };
            assert_eq!(check(filter(1000)), Ok(7));
            assert_eq!(check(filter(1001)), limit);
        }
        assert!(matches!(
            check(r#"[{"topics":[[],[],[],[],[]]}]"#.into()),
            Err(RpcError::Log(evm_rpc::RpcError { code: JSONRPC_INVALID_PARAMS, .. }))
        ));
        assert_eq!(check(r#"[{"address":["0x00"]}]"#.into()), Err(RpcError::Log(evm_rpc::RpcError::new(
            JSONRPC_INVALID_PARAMS,
            "Invalid params",
        ))));
        assert_eq!(check("[]".into()), Err(RpcError::MissingParams));
        assert_eq!(check(r#"{"other":1,"filter":{}}"#.into()), Ok(7));
        assert_eq!(check(r#"{"filter":{},"filter":{}}"#.into()), Err(RpcError::InvalidParams));
        assert_eq!(check(r#" {"filter":{},"filter":{}}"#.into()), Err(RpcError::InvalidParams));
    }

    #[test]
    fn log_bounds_follow_the_interpreted_poll() {
        let admit = |filter: &str, head| log_admission(Some(format!("[{filter}]").as_bytes()), head);
        let err = |code, message: &str| Err(RpcError::Log(evm_rpc::RpcError::new(code, message)));
        let query = admit("{}", 50).unwrap();
        assert_eq!((query.from_block, query.to_block, query.needs_permit), (50, 50, false));
        let query = admit(r#"{"fromBlock":"0x0","toBlock":"0x5"}"#, 50).unwrap();
        assert_eq!((query.needs_permit, query.range_charge), (true, None));
        let query = admit(r#"{"fromBlock":"earliest","toBlock":"0x3e8"}"#, 5000).unwrap();
        assert_eq!((query.needs_permit, query.range_charge), (true, Some(199)));
        assert_eq!(admit(r#"{"fromBlock":"0x4"}"#, 4).map(|q| q.needs_permit), Ok(false));
        assert_eq!(admit(r#"{"fromBlock":"0x6","toBlock":"0x5"}"#, 50), err(JSONRPC_INVALID_PARAMS, "invalid block range"));
        assert_eq!(
            admit(r#"{"fromBlock":"earliest"}"#, 1001),
            err(JSONRPC_INVALID_PARAMS, "query exceeds max block range 1000")
        );
        assert_eq!(admit(r#"{"toBlock":"pending"}"#, 9), err(-32001, "block not found: pending"));
        let hash = format!("0x{}", "11".repeat(32));
        assert_eq!(
            admit(&format!(r#"{{"blockHash":"{hash}"}}"#), 9),
            err(-32001, &format!("block not found: hash {hash}"))
        );
        // A repeated filter member is the #115 visitor's duplicate-field
        // error, as in the evm-rpc handler; it must not collapse last-wins
        // on the way through this wrapper (range and topics alike).
        for filter in [
            r#"{"fromBlock":"0x0","fromBlock":"0x5","toBlock":"0x5"}"#,
            r#"{"topics":[null],"topics":[[null]]}"#,
            r#"{"address":null,"address":null}"#,
        ] {
            assert_eq!(
                admit(filter, 50),
                err(JSONRPC_INVALID_PARAMS, "Invalid params"),
                "{filter}"
            );
        }
        // The named form keeps the same check inside its filter.
        assert_eq!(
            log_admission(
                Some(br#"{"filter":{"fromBlock":"0x0","fromBlock":"0x5"}}"#),
                50
            ),
            err(JSONRPC_INVALID_PARAMS, "Invalid params")
        );
    }
}
