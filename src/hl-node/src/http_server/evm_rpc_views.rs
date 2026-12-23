//! `#115`-grounded parameter decoding, block/tx/receipt/log/feeHistory formatting,
//! and log scanning for `/evm` JSON-RPC methods backed by `NodeEngine`'s persisted
//! `EvmBlockStore`.
//!
//! Anchors:
//! - Parameter names & shapes: `RE-011-i3922-evm-rpc-server-macro` (`#[rpc(server, namespace = "eth")]`).
//! - Missing block-number reads & `pending` -> `null`: `RE-011-i3922-block-number-missing`,
//!   `RE-011-i3922-block-number-siblings` (`0x2a0bf50`, `0x2a238e0`, `0x2a29310`, `0x2a29d30`).
//! - Receipt assembly, bloom, `effectiveGasPrice`, `create_address`: `RE-011-i3922-receipt-logs`,
//!   `RE-011-i3922-receipt-effective-price`, `RE-011-i3922-block-receipts-mapper` (delegated
//!   directly to `evm_rpc::InMemoryEvmRpcBackend::receipt_reply`).
//! - Log scan, chunk checks, topic/address matching, 1 MiB response budget (`-32008`):
//!   `RE-011-i3922-get-logs-limits`, `RE-011-i3922-get-logs-scan` (`0x2a2cb70`, `0x16bffa0`, `0x1450ad0`).
//! - Fee history rows, weighted rewards, and next-block tail: `evm_rpc::fee_history_block`
//!   (`0x2a1fd20`, `0x22e0850`).

use std::fmt;

use evm_rpc::fee_history_block::{
    BaseFeeParams, RewardTxFields, block_fee_entry, block_reward_percentiles, next_block_fees,
};
use evm_rpc::handlers::{
    LOG_RESPONSE_BUDGET, LOG_SCAN_CHUNK, OVERSIZED_RESPONSE_CODE, OVERSIZED_RESPONSE_MESSAGE,
    log_matches, log_response_cost, storage_slot_text::decode_storage_slot_text,
};
use evm_rpc::{
    BlockIdText, FeeHistoryRange, FeeHistoryResult, JSONRPC_INTERNAL_ERROR, JsonVal, LogAdmission,
    MSG_INTERNAL_ERROR, NumberSelector, RpcLog, decode_raw_tx_hex, format_log_json,
    parse_block_id_text, parse_number_text,
};
use global_constants::ChainName;
use node115_base::address_text::parse_address20;
use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::engine::{NodeEngine, format_hex_32};
use crate::evm_blocks::{StoredEvmBlock, StoredEvmTx};

use super::rpc_params::RpcError;

/// Validated `BlockId` parameter (tag, hex height, hash, or EIP-1898 object).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BlockIdSpec {
    Latest,
    Earliest,
    Pending,
    Number(u64),
    Hash([u8; 32]),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawBlockId {
    Text(String),
    BlockNumber(RawBlockNumberObject),
    BlockHash(RawBlockHashObject),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBlockNumberObject {
    block_number: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBlockHashObject {
    block_hash: String,
    #[serde(default)]
    require_canonical: Option<bool>,
}

fn decode_block_id(raw: RawBlockId) -> Result<BlockIdSpec, RpcError> {
    match raw {
        RawBlockId::Text(text) => match parse_block_id_text(&text) {
            Ok(BlockIdText::Hash(hash)) => Ok(BlockIdSpec::Hash(hash)),
            Ok(BlockIdText::Number(sel)) => number_selector_to_block_id(sel),
            Err(_) => Err(RpcError::InvalidParams),
        },
        RawBlockId::BlockNumber(obj) => {
            let sel = parse_number_text(&obj.block_number).map_err(|_| RpcError::InvalidParams)?;
            number_selector_to_block_id(sel)
        }
        RawBlockId::BlockHash(obj) => {
            let _ = obj.require_canonical;
            Ok(BlockIdSpec::Hash(parse_hash32_str(&obj.block_hash)?))
        }
    }
}

fn number_selector_to_block_id(sel: NumberSelector) -> Result<BlockIdSpec, RpcError> {
    match sel.raw_mode {
        0..=2 => Ok(BlockIdSpec::Latest),
        3 => Ok(BlockIdSpec::Earliest),
        4 => Ok(BlockIdSpec::Pending),
        5 => sel.number.map(BlockIdSpec::Number).ok_or(RpcError::InvalidParams),
        _ => Err(RpcError::InvalidParams),
    }
}

/// Resolve a `NumberSelector` as `#115` `0x2a0bf50` does: `pending` -> `None`,
/// `earliest` -> `Some(0)`, `latest`/`safe`/`finalized` -> `Some(head)`, numeric -> `Some(n)`.
pub(super) fn resolve_number_selector_height(sel: NumberSelector, head: u64) -> Option<u64> {
    match sel.raw_mode {
        4 => None,
        3 => Some(0),
        5 => sel.number,
        _ => Some(head),
    }
}

fn parse_hash32_str(text: &str) -> Result<[u8; 32], RpcError> {
    let bytes = decode_raw_tx_hex(text.as_bytes()).map_err(|_| RpcError::InvalidParams)?;
    bytes.try_into().map_err(|_| RpcError::InvalidParams)
}

fn parse_tx_index_value(value: &Value) -> Result<u64, RpcError> {
    match value {
        Value::Number(n) => n.as_u64().ok_or(RpcError::InvalidParams),
        Value::String(s) => {
            let digits = s
                .strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .ok_or(RpcError::InvalidParams)?;
            if digits.is_empty() || digits.len() > 16 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(RpcError::InvalidParams);
            }
            u64::from_str_radix(digits, 16).map_err(|_| RpcError::InvalidParams)
        }
        _ => Err(RpcError::InvalidParams),
    }
}

fn deserialize_strict<'de, S: de::DeserializeSeed<'de>>(
    raw: Option<&'de [u8]>,
    seed: S,
) -> Result<S::Value, RpcError> {
    let raw = raw.ok_or(RpcError::MissingParams)?;
    let mut de = serde_json::Deserializer::from_slice(raw);
    let parsed = seed.deserialize(&mut de).map_err(|_| RpcError::InvalidParams)?;
    de.end().map_err(|_| RpcError::InvalidParams)?;
    Ok(parsed)
}

/// Parse `[address]` or `{"address": ...}` for `eth_usingBigBlocks` (`#115` `0x1f2ab10..0x1f2b1c0`,
/// `RE-011-i3922-using-big-blocks`): accepts positional single-element array or named object
/// with `"address"`, ignores unknown named keys, rejects duplicate `"address"` and extra args.
pub(super) fn parse_single_address(raw: Option<&[u8]>) -> Result<[u8; 20], RpcError> {
    enum Parsed {
        Missing,
        Present(String),
    }
    struct Seed;
    impl<'de> de::DeserializeSeed<'de> for Seed {
        type Value = Parsed;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Parsed;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("positional array or named parameter object")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let Some(first) = seq.next_element::<Option<String>>()? else {
                        return Ok(Parsed::Missing);
                    };
                    let address = first.ok_or_else(|| de::Error::custom("null address"))?;
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom("too many parameters"));
                    }
                    Ok(Parsed::Present(address))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut address: Option<String> = None;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "address" => {
                                if address.is_some() {
                                    return Err(de::Error::duplicate_field("address"));
                                }
                                address = Some(map.next_value()?);
                            }
                            _ => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let address = address.ok_or_else(|| de::Error::missing_field("address"))?;
                    Ok(Parsed::Present(address))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    match deserialize_strict(raw, Seed)? {
        Parsed::Missing => Err(RpcError::MissingParams),
        Parsed::Present(text) => parse_address20(&text).map_err(|_| RpcError::InvalidParams),
    }
}

/// Parse `(address, optional block_id)` for `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`.
pub(super) fn parse_address_opt_block(
    raw: Option<&[u8]>,
) -> Result<[u8; 20], RpcError> {
    enum Parsed {
        Missing,
        Present(String, Option<RawBlockId>),
    }
    struct Seed;
    impl<'de> de::DeserializeSeed<'de> for Seed {
        type Value = Parsed;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Parsed;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("positional array or named parameter object")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let Some(first) = seq.next_element::<Option<String>>()? else {
                        return Ok(Parsed::Missing);
                    };
                    let address = first.ok_or_else(|| de::Error::custom("null address"))?;
                    let block_id = seq.next_element::<Option<RawBlockId>>()?.flatten();
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom("too many parameters"));
                    }
                    Ok(Parsed::Present(address, block_id))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut address: Option<String> = None;
                    let mut block_id: Option<Option<RawBlockId>> = None;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "address" => {
                                if address.is_some() {
                                    return Err(de::Error::duplicate_field("address"));
                                }
                                address = Some(map.next_value()?);
                            }
                            "block_id" | "blockId" => {
                                if block_id.is_some() {
                                    return Err(de::Error::duplicate_field("block_id"));
                                }
                                block_id = Some(map.next_value()?);
                            }
                            _ => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let address = address.ok_or_else(|| de::Error::missing_field("address"))?;
                    Ok(Parsed::Present(address, block_id.flatten()))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    match deserialize_strict(raw, Seed)? {
        Parsed::Missing => Err(RpcError::MissingParams),
        Parsed::Present(addr_text, block_raw) => {
            let address = parse_address20(&addr_text).map_err(|_| RpcError::InvalidParams)?;
            block_raw.map(decode_block_id).transpose()?;
            Ok(address)
        }
    }
}

/// Strict JSON unsigned byte (`0..=255`) for `#115` 32-byte array `JsonStorageKey`
/// (`0x26935b0`), rejecting floats, negative integers (including `-0`), strings, and booleans.
struct StrictStorageByte(u8);

impl<'de> Deserialize<'de> for StrictStorageByte {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = StrictStorageByte;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an unsigned integer in 0..=255")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                u8::try_from(v)
                    .map(StrictStorageByte)
                    .map_err(|_| E::custom("storage byte out of u8 range"))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// `#115` `JsonStorageKey` parameter matching `evm_rpc::handlers::parse_slot_param`:
/// accepts (a) string via `decode_storage_slot_text` (64-hex unprefixed, `0x`/`0o`/`0b` with `_`,
/// or decimal U256), (b) unsigned JSON integer `u64` (`0x21cfe6e`), or (c) 32-element `u8` array
/// (`0x26935b0`).
struct RawStorageKey([u8; 32]);

impl<'de> Deserialize<'de> for RawStorageKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawStorageKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("storage slot string, unsigned u64 integer, or 32-byte array")
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
                decode_storage_slot_text(text)
                    .map(RawStorageKey)
                    .map_err(|_| E::custom("invalid storage slot string"))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                let mut slot = [0u8; 32];
                slot[24..].copy_from_slice(&v.to_be_bytes());
                Ok(RawStorageKey(slot))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut slot = [0u8; 32];
                for byte in &mut slot {
                    let Some(StrictStorageByte(b)) = seq.next_element()? else {
                        return Err(de::Error::custom("storage byte array shorter than 32"));
                    };
                    *byte = b;
                }
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("storage byte array longer than 32"));
                }
                Ok(RawStorageKey(slot))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Parsed parameters for `eth_getStorageAt`.
pub(super) struct StorageAtParams {
    pub(super) address: [u8; 20],
    pub(super) slot: [u8; 32],
}

/// Parse `(address, slot, optional block_id)` for `eth_getStorageAt`.
pub(super) fn parse_storage_params(raw: Option<&[u8]>) -> Result<StorageAtParams, RpcError> {
    enum Parsed {
        Missing,
        Present(String, [u8; 32], Option<RawBlockId>),
    }
    struct Seed;
    impl<'de> de::DeserializeSeed<'de> for Seed {
        type Value = Parsed;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Parsed;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("positional array or named parameter object")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let Some(first) = seq.next_element::<Option<String>>()? else {
                        return Ok(Parsed::Missing);
                    };
                    let address = first.ok_or_else(|| de::Error::custom("null address"))?;
                    let Some(RawStorageKey(slot)) = seq.next_element::<RawStorageKey>()? else {
                        return Ok(Parsed::Missing);
                    };
                    let block_id = seq.next_element::<Option<RawBlockId>>()?.flatten();
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom("too many parameters"));
                    }
                    Ok(Parsed::Present(address, slot, block_id))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut address: Option<String> = None;
                    let mut index: Option<RawStorageKey> = None;
                    let mut block_id: Option<Option<RawBlockId>> = None;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "address" => {
                                if address.is_some() {
                                    return Err(de::Error::duplicate_field("address"));
                                }
                                address = Some(map.next_value()?);
                            }
                            "index" => {
                                if index.is_some() {
                                    return Err(de::Error::duplicate_field("index"));
                                }
                                index = Some(map.next_value()?);
                            }
                            "block_id" | "blockId" => {
                                if block_id.is_some() {
                                    return Err(de::Error::duplicate_field("block_id"));
                                }
                                block_id = Some(map.next_value()?);
                            }
                            _ => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let address = address.ok_or_else(|| de::Error::missing_field("address"))?;
                    let RawStorageKey(slot) =
                        index.ok_or_else(|| de::Error::missing_field("index"))?;
                    Ok(Parsed::Present(address, slot, block_id.flatten()))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    match deserialize_strict(raw, Seed)? {
        Parsed::Missing => Err(RpcError::MissingParams),
        Parsed::Present(addr_text, slot, block_raw) => {
            let address = parse_address20(&addr_text).map_err(|_| RpcError::InvalidParams)?;
            block_raw.map(decode_block_id).transpose()?;
            Ok(StorageAtParams { address, slot })
        }
    }
}

/// Parse `(number, full)` for `eth_getBlockByNumber`.
///
/// Mirrors `#115` / `evm-rpc`: `number` is decoded via `parse_number_text`; omitted `full`
/// defaults to `false`; any non-bool `full` (`"true"`, `1`, `null`) is `-32602`.
pub(super) fn parse_block_by_number(raw: Option<&[u8]>) -> Result<(NumberSelector, bool), RpcError> {
    enum Parsed {
        Missing,
        Present(String, bool),
    }
    struct Seed;
    impl<'de> de::DeserializeSeed<'de> for Seed {
        type Value = Parsed;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Parsed;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("positional array or named parameter object")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let Some(first) = seq.next_element::<Option<String>>()? else {
                        return Ok(Parsed::Missing);
                    };
                    let number = first.ok_or_else(|| de::Error::custom("null number"))?;
                    let full = match seq.next_element::<Value>()? {
                        None => false,
                        Some(Value::Bool(b)) => b,
                        Some(_) => return Err(de::Error::custom("full must be bool")),
                    };
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom("too many parameters"));
                    }
                    Ok(Parsed::Present(number, full))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut number: Option<String> = None;
                    let mut full: Option<bool> = None;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "number" => {
                                if number.is_some() {
                                    return Err(de::Error::duplicate_field("number"));
                                }
                                number = Some(map.next_value()?);
                            }
                            "full" => {
                                if full.is_some() {
                                    return Err(de::Error::duplicate_field("full"));
                                }
                                full = Some(map.next_value()?);
                            }
                            _ => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let number = number.ok_or_else(|| de::Error::missing_field("number"))?;
                    Ok(Parsed::Present(number, full.unwrap_or(false)))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    match deserialize_strict(raw, Seed)? {
        Parsed::Missing => Err(RpcError::MissingParams),
        Parsed::Present(number_text, full) => {
            let selector = parse_number_text(&number_text).map_err(|_| RpcError::InvalidParams)?;
            Ok((selector, full))
        }
    }
}

/// Parse `(hash, full)` for `eth_getBlockByHash`.
pub(super) fn parse_block_by_hash(raw: Option<&[u8]>) -> Result<([u8; 32], bool), RpcError> {
    enum Parsed {
        Missing,
        Present(String, bool),
    }
    struct Seed;
    impl<'de> de::DeserializeSeed<'de> for Seed {
        type Value = Parsed;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Parsed;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("positional array or named parameter object")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let Some(first) = seq.next_element::<Option<String>>()? else {
                        return Ok(Parsed::Missing);
                    };
                    let hash = first.ok_or_else(|| de::Error::custom("null hash"))?;
                    let full = match seq.next_element::<Value>()? {
                        None => false,
                        Some(Value::Bool(b)) => b,
                        Some(_) => return Err(de::Error::custom("full must be bool")),
                    };
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom("too many parameters"));
                    }
                    Ok(Parsed::Present(hash, full))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut hash: Option<String> = None;
                    let mut full: Option<bool> = None;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "hash" => {
                                if hash.is_some() {
                                    return Err(de::Error::duplicate_field("hash"));
                                }
                                hash = Some(map.next_value()?);
                            }
                            "full" => {
                                if full.is_some() {
                                    return Err(de::Error::duplicate_field("full"));
                                }
                                full = Some(map.next_value()?);
                            }
                            _ => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let hash = hash.ok_or_else(|| de::Error::missing_field("hash"))?;
                    Ok(Parsed::Present(hash, full.unwrap_or(false)))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    match deserialize_strict(raw, Seed)? {
        Parsed::Missing => Err(RpcError::MissingParams),
        Parsed::Present(hash_text, full) => Ok((parse_hash32_str(&hash_text)?, full)),
    }
}

/// Parse `[hash]` or `{"hash": ...}` for `eth_getBlockTransactionCountByHash`,
/// `eth_getTransactionByHash`, `eth_getTransactionReceipt`, and
/// `eth_getSystemTxsByBlockHash`. Like `evm_rpc::handlers::parse_single_hash_param`
/// (the four single-hash methods reach #115 `0x298e150` through both the named
/// visitor and the positional path), the hash may be a hex string or an array
/// of 32 integer bytes.
pub(super) fn parse_single_hash(raw: Option<&[u8]>) -> Result<[u8; 32], RpcError> {
    enum Parsed {
        Missing,
        Present(Value),
    }
    struct Seed;
    impl<'de> de::DeserializeSeed<'de> for Seed {
        type Value = Parsed;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Parsed;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("positional array or named parameter object")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let Some(first) = seq.next_element::<Option<Value>>()? else {
                        return Ok(Parsed::Missing);
                    };
                    let hash = first.ok_or_else(|| de::Error::custom("null hash"))?;
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom("too many parameters"));
                    }
                    Ok(Parsed::Present(hash))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut hash: Option<Value> = None;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "hash" => {
                                if hash.is_some() {
                                    return Err(de::Error::duplicate_field("hash"));
                                }
                                hash = Some(map.next_value()?);
                            }
                            _ => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let hash = hash.ok_or_else(|| de::Error::missing_field("hash"))?;
                    Ok(Parsed::Present(hash))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    match deserialize_strict(raw, Seed)? {
        Parsed::Missing => Err(RpcError::MissingParams),
        Parsed::Present(hash) => parse_single_hash_value(&hash),
    }
}

/// One single-hash value: a hex string, or the fixed 32-byte array the #115
/// reader at `0x26944d0` accepts (integer payloads below 256; JSON decimals,
/// exponents, and `-0` fail, as in `evm_rpc::handlers::hash_byte`). A 33rd
/// scalar element that is not a byte is the dropped length probe at
/// `0x2694568`; a 33rd byte or container is a length error.
fn parse_single_hash_value(value: &Value) -> Result<[u8; 32], RpcError> {
    match value {
        Value::String(text) => parse_hash32_str(text),
        Value::Array(items) => {
            let bytes = match items.as_slice() {
                [prefix @ .., last]
                    if prefix.len() == 32
                        && !matches!(last, Value::Array(_) | Value::Object(_))
                        && hash_byte_value(last).is_none() =>
                {
                    prefix
                }
                _ => items,
            };
            if bytes.len() != 32 {
                return Err(RpcError::InvalidParams);
            }
            let mut hash = [0u8; 32];
            for (out, item) in hash.iter_mut().zip(bytes) {
                *out = hash_byte_value(item).ok_or(RpcError::InvalidParams)?;
            }
            Ok(hash)
        }
        _ => Err(RpcError::InvalidParams),
    }
}

fn hash_byte_value(value: &Value) -> Option<u8> {
    let number = value.as_number()?;
    if number.to_string() == "-0" {
        return None;
    }
    u8::try_from(number.as_u64()?).ok()
}

/// Parse `[number]` or `{"number": ...}` for `eth_getBlockTransactionCountByNumber`.
pub(super) fn parse_single_block_number(raw: Option<&[u8]>) -> Result<NumberSelector, RpcError> {
    enum Parsed {
        Missing,
        Present(String),
    }
    struct Seed;
    impl<'de> de::DeserializeSeed<'de> for Seed {
        type Value = Parsed;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Parsed;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("positional array or named parameter object")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let Some(first) = seq.next_element::<Option<String>>()? else {
                        return Ok(Parsed::Missing);
                    };
                    let number = first.ok_or_else(|| de::Error::custom("null number"))?;
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom("too many parameters"));
                    }
                    Ok(Parsed::Present(number))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut number: Option<String> = None;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "number" => {
                                if number.is_some() {
                                    return Err(de::Error::duplicate_field("number"));
                                }
                                number = Some(map.next_value()?);
                            }
                            _ => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let number = number.ok_or_else(|| de::Error::missing_field("number"))?;
                    Ok(Parsed::Present(number))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    match deserialize_strict(raw, Seed)? {
        Parsed::Missing => Err(RpcError::MissingParams),
        Parsed::Present(text) => parse_number_text(&text).map_err(|_| RpcError::InvalidParams),
    }
}

/// Parse `[block_id]` or `{"block_id"|"blockId": ...}` for `eth_getBlockReceipts`.
pub(super) fn parse_block_receipts_param(raw: Option<&[u8]>) -> Result<BlockIdSpec, RpcError> {
    enum Parsed {
        Missing,
        Present(RawBlockId),
    }
    struct Seed;
    impl<'de> de::DeserializeSeed<'de> for Seed {
        type Value = Parsed;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Parsed;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("positional array or named parameter object")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let Some(first) = seq.next_element::<Option<RawBlockId>>()? else {
                        return Ok(Parsed::Missing);
                    };
                    let block_id = first.ok_or_else(|| de::Error::custom("null block_id"))?;
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom("too many parameters"));
                    }
                    Ok(Parsed::Present(block_id))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut block_id: Option<RawBlockId> = None;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "block_id" | "blockId" => {
                                if block_id.is_some() {
                                    return Err(de::Error::duplicate_field("block_id"));
                                }
                                block_id = Some(map.next_value()?);
                            }
                            _ => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let block_id = block_id.ok_or_else(|| de::Error::missing_field("block_id"))?;
                    Ok(Parsed::Present(block_id))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    match deserialize_strict(raw, Seed)? {
        Parsed::Missing => Err(RpcError::MissingParams),
        Parsed::Present(block_id) => decode_block_id(block_id),
    }
}

/// Parse `(number, index)` for `eth_getTransactionByBlockNumberAndIndex` (both decoded
/// before reading the block, matching `#115` `0x2d07e10 -> 0x2d10750`).
pub(super) fn parse_tx_by_number_and_index(
    raw: Option<&[u8]>,
) -> Result<(NumberSelector, usize), RpcError> {
    enum Parsed {
        Missing,
        Present(String, Value),
    }
    struct Seed;
    impl<'de> de::DeserializeSeed<'de> for Seed {
        type Value = Parsed;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Parsed;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("positional array or named parameter object")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let Some(first) = seq.next_element::<Option<String>>()? else {
                        return Ok(Parsed::Missing);
                    };
                    let number = first.ok_or_else(|| de::Error::custom("null number"))?;
                    let Some(index) = seq.next_element::<Value>()? else {
                        return Ok(Parsed::Missing);
                    };
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom("too many parameters"));
                    }
                    Ok(Parsed::Present(number, index))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut number: Option<String> = None;
                    let mut index: Option<Value> = None;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "number" => {
                                if number.is_some() {
                                    return Err(de::Error::duplicate_field("number"));
                                }
                                number = Some(map.next_value()?);
                            }
                            "index" => {
                                if index.is_some() {
                                    return Err(de::Error::duplicate_field("index"));
                                }
                                index = Some(map.next_value()?);
                            }
                            _ => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let number = number.ok_or_else(|| de::Error::missing_field("number"))?;
                    let index = index.ok_or_else(|| de::Error::missing_field("index"))?;
                    Ok(Parsed::Present(number, index))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    match deserialize_strict(raw, Seed)? {
        Parsed::Missing => Err(RpcError::MissingParams),
        Parsed::Present(number_text, index_val) => {
            let selector = parse_number_text(&number_text).map_err(|_| RpcError::InvalidParams)?;
            let idx = parse_tx_index_value(&index_val)?;
            let idx = usize::try_from(idx).map_err(|_| RpcError::InvalidParams)?;
            Ok((selector, idx))
        }
    }
}

/// Parse `(hash, index)` for `eth_getTransactionByBlockHashAndIndex`.
pub(super) fn parse_tx_by_hash_and_index(
    raw: Option<&[u8]>,
) -> Result<([u8; 32], usize), RpcError> {
    enum Parsed {
        Missing,
        Present(String, Value),
    }
    struct Seed;
    impl<'de> de::DeserializeSeed<'de> for Seed {
        type Value = Parsed;
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Parsed;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("positional array or named parameter object")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let Some(first) = seq.next_element::<Option<String>>()? else {
                        return Ok(Parsed::Missing);
                    };
                    let hash = first.ok_or_else(|| de::Error::custom("null hash"))?;
                    let Some(index) = seq.next_element::<Value>()? else {
                        return Ok(Parsed::Missing);
                    };
                    if seq.next_element::<IgnoredAny>()?.is_some() {
                        return Err(de::Error::custom("too many parameters"));
                    }
                    Ok(Parsed::Present(hash, index))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut hash: Option<String> = None;
                    let mut index: Option<Value> = None;
                    while let Some(key) = map.next_key::<String>()? {
                        match key.as_str() {
                            "hash" => {
                                if hash.is_some() {
                                    return Err(de::Error::duplicate_field("hash"));
                                }
                                hash = Some(map.next_value()?);
                            }
                            "index" => {
                                if index.is_some() {
                                    return Err(de::Error::duplicate_field("index"));
                                }
                                index = Some(map.next_value()?);
                            }
                            _ => {
                                let _ = map.next_value::<IgnoredAny>()?;
                            }
                        }
                    }
                    let hash = hash.ok_or_else(|| de::Error::missing_field("hash"))?;
                    let index = index.ok_or_else(|| de::Error::missing_field("index"))?;
                    Ok(Parsed::Present(hash, index))
                }
            }
            deserializer.deserialize_any(V)
        }
    }

    match deserialize_strict(raw, Seed)? {
        Parsed::Missing => Err(RpcError::MissingParams),
        Parsed::Present(hash_text, index_val) => {
            let hash = parse_hash32_str(&hash_text)?;
            let idx = parse_tx_index_value(&index_val)?;
            let idx = usize::try_from(idx).map_err(|_| RpcError::InvalidParams)?;
            Ok((hash, idx))
        }
    }
}

/// Project an ordinary transaction using its enclosing block coordinates and base fee.
pub(super) fn format_tx_json(block: &StoredEvmBlock, tx_index: usize, tx: &StoredEvmTx) -> String {
    let row = tx.to_rpc(block.hash, block.number, tx_index as u64);
    evm_rpc::handlers::format_tx_json(&row, Some(block.base_fee_per_gas))
}

/// Format a block's system transactions matching `#115` `0x232dff0` -> `0x255bc60`
/// (`RE-011-evm-block-projection-115/system-rows`) and `evm_rpc::handlers::format_system_transactions`
/// byte-for-byte, projecting `blockHash`, `blockNumber`, and `transactionIndex` (`0..N`) from `block`.
pub(super) fn format_system_transactions_json(block: &StoredEvmBlock) -> String {
    let mut out = String::from("[");
    for (idx, tx) in block.system_transactions.iter().enumerate() {
        if idx != 0 {
            out.push(',');
        }
        let row = tx.to_rpc(block.hash, block.number, idx as u64);
        out.push_str(&evm_rpc::handlers::format_tx_json(&row, None));
    }
    out.push(']');
    out
}

/// #115 rejects nonempty ommers at 0x41d5f1b and emits the empty list at 0x299e332.
/// Format an executed EVM block matching `evm_rpc::handlers::EvmRpcServer::format_block_json`
/// byte-for-byte.
pub(super) fn format_block_json(block: &StoredEvmBlock, full_txs: bool) -> String {
    let txs_json = if full_txs {
        let mut s = String::from("[");
        for (idx, tx) in block.transactions.iter().enumerate() {
            if idx != 0 {
                s.push(',');
            }
            s.push_str(&format_tx_json(block, idx, tx));
        }
        s.push(']');
        s
    } else {
        let mut s = String::from("[");
        for (idx, tx) in block.transactions.iter().enumerate() {
            if idx != 0 {
                s.push(',');
            }
            s.push('"');
            s.push_str(&format_hex_32(&tx.hash));
            s.push('"');
        }
        s.push(']');
        s
    };
    format!(
        r#"{{"number":"{:#x}","hash":"{}","parentHash":"{}","timestamp":"{:#x}","gasLimit":"{:#x}","gasUsed":"{:#x}","baseFeePerGas":"{:#x}","uncles":[],"transactions":{}}}"#,
        block.number,
        format_hex_32(&block.hash),
        format_hex_32(&block.parent_hash),
        block.timestamp,
        block.gas_limit,
        block.gas_used,
        block.base_fee_per_gas,
        txs_json,
    )
}

/// Format one transaction receipt through `#115`-verified `evm_rpc::InMemoryEvmRpcBackend::receipt_reply`.
pub(super) fn format_receipt_json(
    chain: ChainName,
    block: &StoredEvmBlock,
    tx_index: usize,
) -> Result<String, RpcError> {
    let backend = block.to_single_block_backend(chain);
    let Some(receipt) = block.rpc_receipt(tx_index) else {
        return Ok("null".to_string());
    };
    match backend.receipt_reply(&receipt).map_err(RpcError::Log)? {
        Some(json) => Ok(json),
        None => Ok("null".to_string()),
    }
}

/// Format all receipts of an executed block through `#115`-verified
/// `evm_rpc::InMemoryEvmRpcBackend::receipt_reply`.
pub(super) fn format_block_receipts_json(
    chain: ChainName,
    block: &StoredEvmBlock,
) -> Result<String, RpcError> {
    let backend = block.to_single_block_backend(chain);
    let mut replies = Vec::with_capacity(block.transactions.len());
    for tx_index in 0..block.transactions.len() {
        let Some(receipt) = block.rpc_receipt(tx_index) else {
            continue;
        };
        if let Some(json) = backend.receipt_reply(&receipt).map_err(RpcError::Log)? {
            replies.push(json);
        }
    }
    Ok(format!("[{}]", replies.join(",")))
}

/// Scan executed HyperEVM block logs matching `#115` `0x2a2cb70` (`RE-011-i3922-get-logs-scan`):
/// chunked archive reads of 5 blocks (failing with `-32602 "invalid block range"` on any missing
/// block in a chunk), `toBlock == "earliest"` and `blockHash` checks, `log_matches`, and the
/// 1 MiB response-size budget (`-32008 "Response is too big"` + `"Exceeded max limit of 1048576"`).
pub(super) fn scan_logs_for_engine(
    engine: &NodeEngine,
    raw_filter: &JsonVal,
    query: &LogAdmission,
) -> Result<String, RpcError> {
    if !engine.has_evm_blocks() {
        if query.to_block > engine.evm_head() {
            return Err(RpcError::Log(evm_rpc::RpcError::invalid_params(
                "invalid block range",
            )));
        }
        return Ok("[]".to_string());
    }
    let filter_block_hash = match raw_filter.get_field("blockHash") {
        Some(JsonVal::Str(text)) => Some(parse_hash32_str(text)?),
        _ => None,
    };
    let to_earliest = match raw_filter.get_field("toBlock") {
        Some(JsonVal::Str(text)) => {
            parse_number_text(text).is_ok_and(|sel| sel.raw_mode == 3)
        }
        _ => false,
    };

    let mut budget = LOG_RESPONSE_BUDGET;
    let mut formatted = Vec::new();
    for number in query.from_block..=query.to_block {
        if (number - query.from_block).is_multiple_of(LOG_SCAN_CHUNK) {
            let end = number.saturating_add(LOG_SCAN_CHUNK - 1).min(query.to_block);
            let stored = engine.evm_blocks().blocks().range(number..=end).count() as u64;
            if stored != end - number + 1 {
                return Err(RpcError::Log(evm_rpc::RpcError::invalid_params(
                    "invalid block range",
                )));
            }
        }
        let block = engine
            .evm_block_at(number)
            .expect("chunk presence check verified block exists");
        let skip = to_earliest || filter_block_hash.is_some_and(|hash| hash != block.hash);
        let mut log_index = 0u64;
        for (tx_idx, (tx, receipt)) in block.transactions.iter().zip(&block.receipts).enumerate() {
            for log in &receipt.logs {
                let current_log_index = log_index;
                log_index = log_index.saturating_add(1);
                if skip || !log_matches(&query.addresses, &query.topics, &log.address, &log.topics) {
                    continue;
                }
                let cost = log_response_cost(log.topics.len(), log.data.len());
                budget = budget.checked_sub(cost).ok_or_else(|| {
                    RpcError::Log(evm_rpc::RpcError::with_data(
                        OVERSIZED_RESPONSE_CODE,
                        OVERSIZED_RESPONSE_MESSAGE,
                        format!("\"Exceeded max limit of {LOG_RESPONSE_BUDGET}\""),
                    ))
                })?;
                let rpc_log = RpcLog {
                    block_number: block.number,
                    block_hash: block.hash,
                    tx_hash: Some(tx.hash),
                    tx_index: tx_idx as u64,
                    log_index: current_log_index,
                    address: log.address,
                    topics: log.topics.clone(),
                    data: log.data.clone(),
                    block_timestamp: Some(block.timestamp),
                    removed: false,
                };
                formatted.push(format_log_json(&rpc_log));
            }
        }
    }
    Ok(format!("[{}]", formatted.join(",")))
}

/// Compute `eth_feeHistory` over persisted executed EVM blocks through `evm_rpc::fee_history_block`.
/// Matches `#115` `0x2a205d0` (`RE-011-node115-fee-history-range-rows`): any missing block in
/// `oldest..=newest` rejects the whole request with `-32602 "invalid block range"`.
pub(super) fn compute_fee_history(
    engine: &NodeEngine,
    range: FeeHistoryRange,
    percentiles: Option<&[f64]>,
) -> Result<FeeHistoryResult, RpcError> {
    let blocks: Vec<&StoredEvmBlock> = (range.oldest_block..=range.newest_block)
        .filter_map(|height| engine.evm_block_at(height))
        .collect();
    if blocks.len() as u64 != range.count {
        return Err(RpcError::Log(evm_rpc::RpcError::invalid_params("invalid block range")));
    }
    let mut res = FeeHistoryResult {
        oldest_block: range.oldest_block,
        reward: percentiles.map(|_| Vec::with_capacity(blocks.len())),
        ..FeeHistoryResult::default()
    };
    let mut last_header = None;
    for block in blocks {
        let header = block.fee_fields();
        let entry = block_fee_entry(&header);
        res.base_fee_per_gas.push(entry.base_fee_per_gas);
        res.gas_used_ratio.push(entry.gas_used_ratio);
        res.base_fee_per_blob_gas.push(entry.base_fee_per_blob_gas);
        res.blob_gas_used_ratio.push(entry.blob_gas_used_ratio);
        if let (Some(rows), Some(pcts)) = (res.reward.as_mut(), percentiles) {
            let tx_fields: Vec<RewardTxFields> = block
                .transactions
                .iter()
                .map(StoredEvmTx::reward_fields)
                .collect();
            let cumulative: Vec<u64> = block
                .receipts
                .iter()
                .map(|receipt| receipt.cumulative_gas_used)
                .collect();
            let row = block_reward_percentiles(
                &tx_fields,
                &cumulative,
                block.base_fee_per_gas,
                pcts,
            )
            .map_err(|_| {
                RpcError::Log(evm_rpc::RpcError::new(
                    JSONRPC_INTERNAL_ERROR,
                    MSG_INTERNAL_ERROR,
                ))
            })?;
            rows.push(row);
        }
        last_header = Some(header);
    }
    if let Some(last) = last_header {
        let next = next_block_fees(&last, BaseFeeParams::FALLBACK).map_err(|_| {
            RpcError::Log(evm_rpc::RpcError::new(
                JSONRPC_INTERNAL_ERROR,
                MSG_INTERNAL_ERROR,
            ))
        })?;
        res.base_fee_per_gas.push(next.base_fee_per_gas);
        res.base_fee_per_blob_gas.push(next.base_fee_per_blob_gas);
    }
    Ok(res)
}

#[test]
fn restored_block_has_empty_uncles_in_both_transaction_views() {
    use crate::evm_blocks::EvmBlockStore;
    use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter};

    let store = EvmBlockStore::decode_canonical(&EvmBlockStore::sample().encode()).unwrap();
    let block = store.block_by_number(1).unwrap();
    let mut rpc = EvmRpcServer::new(
        block.to_single_block_backend(ChainName::Testnet),
        ExpensiveCallLimiter::new(4, 4, 5.0, 5.0),
    );
    for full in [false, true] {
        let view = format_block_json(block, full);
        let request = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x1",{full}]}}"#
        );
        let (status, reply) = rpc.handle_http_body(request.as_bytes());
        assert_eq!(status, 200);
        let parsed = evm_rpc::parse_json(&reply).unwrap();
        let result = parsed.get_field("result").unwrap();
        assert_eq!(result, &evm_rpc::parse_json(&view).unwrap());
        // #115 checks the ommer count at 0x41d5f1b and writes the array at 0x299e332.
        assert_eq!(result.get_field("uncles"), Some(&JsonVal::Array(vec![])));
        assert!(view.contains(r#""uncles":[],"transactions":"#));
    }
}

#[test]
fn restored_transaction_prices_use_caps_and_block_context() {
    use crate::evm_blocks::EvmBlockStore;
    use evm_rpc::DynamicFee;

    let mut block = EvmBlockStore::sample().block_by_number(1).unwrap().clone();
    let system = &mut block.system_transactions[0];
    system.tx_type = 2;
    system.dynamic_fee = Some(DynamicFee {
        max_fee_per_gas: (1 << 64) + 15,
        max_priority_fee_per_gas: 0,
    });
    block.transactions[0].gas_price = 17;
    let mut archive = EvmBlockStore::default();
    archive.insert_block(block).unwrap();
    let restored = EvmBlockStore::decode_canonical(&archive.encode()).unwrap();
    let block = restored.block_by_number(1).unwrap();
    let full = format_block_json(block, true);
    let tx = format_tx_json(block, 0, &block.transactions[0]);
    assert!(full.contains(&tx));
    assert!(tx.contains(r#""maxFeePerGas":"0xbebc200","maxPriorityFeePerGas":"0x2faf080""#));
    assert!(tx.contains(r#""gasPrice":"0x8f0d180""#));
    assert!(!format_block_json(block, false).contains("maxFeePerGas"));
    let system = format_system_transactions_json(block);
    assert!(system.contains(r#""maxFeePerGas":"0x1000000000000000f","maxPriorityFeePerGas":"0x0""#));
    assert!(system.contains(r#""gasPrice":"0x1000000000000000f""#));
    assert!(system.contains(r#""transactionIndex":"0x0""#));
}

#[test]
fn single_hash_accepts_byte_array_like_evm_rpc() {
    let bytes: Vec<String> = (0..32).map(|i| i.to_string()).collect();
    let positional = format!("[[{}]]", bytes.join(","));
    let expected: [u8; 32] = core::array::from_fn(|i| i as u8);
    assert_eq!(parse_single_hash(Some(positional.as_bytes())), Ok(expected));
    let named = format!("{{\"hash\":[{}]}}", bytes.join(","));
    assert_eq!(parse_single_hash(Some(named.as_bytes())), Ok(expected));
    // Hex-string form is unchanged, and a short array still fails.
    let hex = format!("[\"0x{}\" ]", "00".repeat(32)).replace(' ', "");
    assert_eq!(parse_single_hash(Some(hex.as_bytes())), Ok([0u8; 32]));
    assert!(parse_single_hash(Some(b"[[1,2,3]]")).is_err());
    let mut bad = bytes.clone();
    bad[0] = "256".to_string();
    let positional = format!("[[{}]]", bad.join(","));
    assert!(parse_single_hash(Some(positional.as_bytes())).is_err());
}
