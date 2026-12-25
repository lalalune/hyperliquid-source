//! Parameters of the five `/evm` methods that read an account: `eth_getBalance`,
//! `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt` and `eth_usingBigBlocks`.
//!
//! #115 reads an array one element at a time and leaves what follows the last one it needs. Every
//! refusal has the text of its decoder as `data`. The texts are those of `alloy`'s readers, compared
//! with the replies of #115 in `RE-012-i11361-evm-state-replies`.

use std::fmt;

use evm_rpc::handlers::storage_slot_text::decode_storage_slot_text;
use serde::Deserialize;
use serde::de::{Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use super::rpc_params::RpcError;

pub(super) type Address = [u8; 20];

/// `N` bytes as hexadecimal text, `0x` being optional, or as an array of numbers.
struct Bytes<const N: usize>([u8; N]);

/// The decoder of `N` bytes. The length is checked before the digits.
fn hex_bytes<const N: usize>(text: &str) -> Result<[u8; N], String> {
    let digits = text.strip_prefix("0x").unwrap_or(text).as_bytes();
    if digits.len() % 2 != 0 {
        return Err("Odd number of digits".into());
    }
    if digits.len() != 2 * N {
        return Err("Invalid string length".into());
    }
    let mut bytes = [0; N];
    for (index, &digit) in digits.iter().enumerate() {
        let value = char::from(digit)
            .to_digit(16)
            .ok_or_else(|| format!("Invalid character {:?} at position {index}", char::from(digit)))?;
        bytes[index / 2] = bytes[index / 2] << 4 | value as u8;
    }
    Ok(bytes)
}

impl<'de, const N: usize> Deserialize<'de> for Bytes<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for V<N> {
            type Value = Bytes<N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let digits = 2 * N;
                write!(f, "{N} bytes, represented as a hex string of length {digits}, an array of u8, or raw bytes")
            }
            fn visit_str<E: Error>(self, text: &str) -> Result<Self::Value, E> {
                hex_bytes(text).map(Bytes).map_err(E::custom)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let length = |count| A::Error::invalid_length(count, &format!("exactly {N} bytes").as_str());
                let mut bytes = [0; N];
                for (index, byte) in bytes.iter_mut().enumerate() {
                    *byte = seq.next_element()?.ok_or_else(|| length(index))?;
                }
                match seq.next_element::<u8>() {
                    Ok(Some(_)) => Err(length(N + 1)),
                    _ => Ok(Bytes(bytes)),
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// A block number or tag. The methods here decode it and do not use it.
struct BlockNumber;

fn block_number(text: &str) -> Result<BlockNumber, String> {
    let text = text.to_lowercase();
    if ["latest", "finalized", "safe", "earliest", "pending"].contains(&text.as_str()) {
        return Ok(BlockNumber);
    }
    let digits = text.strip_prefix("0x").ok_or("hex string without 0x prefix")?;
    u64::from_str_radix(digits, 16).map(|_| BlockNumber).map_err(|error| error.to_string())
}

impl<'de> Deserialize<'de> for BlockNumber {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        block_number(&String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

/// A block number, tag or hash, or the object of EIP-1898. Also only decoded.
struct Block;

impl<'de> Deserialize<'de> for Block {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Block;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Block identifier following EIP-1898")
            }
            fn visit_str<E: Error>(self, text: &str) -> Result<Self::Value, E> {
                if text.len() == 66 {
                    hex_bytes::<32>(text).map(|_| Block).map_err(E::custom)
                } else {
                    block_number(text).map(|_| Block).map_err(E::custom)
                }
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let (mut number, mut hash, mut canonical) = (false, false, false);
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "blockNumber" if number || hash => return Err(A::Error::duplicate_field("blockNumber")),
                        "blockNumber" if canonical => {
                            return Err(A::Error::custom("Non-valid require_canonical field"));
                        }
                        "blockNumber" => {
                            map.next_value::<BlockNumber>()?;
                            number = true;
                        }
                        "blockHash" if number || hash => return Err(A::Error::duplicate_field("blockHash")),
                        "blockHash" => {
                            map.next_value::<Bytes<32>>()?;
                            hash = true;
                        }
                        "requireCanonical" if number || canonical => {
                            return Err(A::Error::duplicate_field("requireCanonical"));
                        }
                        "requireCanonical" => {
                            map.next_value::<bool>()?;
                            canonical = true;
                        }
                        key => {
                            let known = &["blockNumber", "blockHash", "requireCanonical"];
                            return Err(A::Error::unknown_field(key, known));
                        }
                    }
                }
                if number || hash {
                    Ok(Block)
                } else {
                    Err(A::Error::custom(
                        "Expected `blockNumber` or `blockHash` with `requireCanonical` optionally",
                    ))
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// A storage slot: 32 bytes, or a number. One text covers every refusal.
struct Slot([u8; 32]);

impl<'de> Deserialize<'de> for Slot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let slot = match Value::deserialize(deserializer)? {
            Value::String(text) => decode_storage_slot_text(&text).ok(),
            Value::Number(number) => number.as_u64().map(|number| {
                let mut slot = [0; 32];
                slot[24..].copy_from_slice(&number.to_be_bytes());
                slot
            }),
            Value::Array(bytes) => bytes
                .iter()
                .map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                .collect::<Option<Vec<u8>>>()
                .and_then(|bytes| bytes.try_into().ok()),
            _ => None,
        };
        slot.map(Slot)
            .ok_or_else(|| D::Error::custom("data did not match any variant of untagged enum JsonStorageKey"))
    }
}

fn refused(error: impl ToString) -> RpcError {
    RpcError::RefusedParams(error.to_string())
}

/// The elements of an array of parameters. A value that is not read is not checked.
struct Positional<'a>(&'a str);

impl<'a> Positional<'a> {
    fn read<T: Deserialize<'a>>(&mut self) -> Result<Option<T>, RpcError> {
        let text = match self.0.as_bytes().first() {
            None | Some(b']') => return Ok(None),
            Some(b'[' | b',') => &self.0[1..],
            Some(_) => {
                return Err(refused(format!("Invalid params. Expected one of '[', ']' or ',' but found {:?}", self.0)));
            }
        };
        let mut values = serde_json::Deserializer::from_str(text).into_iter();
        let value = values.next().transpose().map_err(refused)?;
        self.0 = text[values.byte_offset()..].trim_start();
        Ok(value)
    }

    fn next<T: Deserialize<'a>>(&mut self) -> Result<T, RpcError> {
        self.read()?.ok_or(RpcError::MissingParams)
    }
}

/// Reads the parameters with `named` from an object and with `positional` from anything else.
fn read<'a, T: Deserialize<'a>, R>(
    raw: Option<&'a [u8]>,
    named: fn(T) -> R,
    positional: fn(Positional<'a>) -> Result<R, RpcError>,
) -> Result<R, RpcError> {
    let raw = std::str::from_utf8(raw.unwrap_or_default()).map_err(refused)?.trim();
    if raw.starts_with('{') {
        serde_json::from_str(raw).map(named).map_err(refused)
    } else {
        // Only the array without a space counts as empty.
        positional(Positional(if ["null", "[]"].contains(&raw) { "" } else { raw }))
    }
}

/// `eth_usingBigBlocks`.
pub(super) fn address(raw: Option<&[u8]>) -> Result<Address, RpcError> {
    #[derive(Deserialize)]
    struct Named {
        address: Bytes<20>,
    }
    read(raw, |named: Named| named.address.0, |mut params| Ok(params.next::<Bytes<20>>()?.0))
}

/// `eth_getBalance`, `eth_getTransactionCount` and `eth_getCode`.
pub(super) fn address_and_block(raw: Option<&[u8]>) -> Result<Address, RpcError> {
    #[derive(Deserialize)]
    struct Named {
        address: Bytes<20>,
        #[serde(alias = "blockId", rename = "block_id")]
        _block: Option<Block>,
    }
    read(raw, |named: Named| named.address.0, |mut params| {
        let address = params.next::<Bytes<20>>()?.0;
        params.read::<Option<Block>>()?;
        Ok(address)
    })
}

/// `eth_getStorageAt`: the address and the slot.
pub(super) fn address_and_slot(raw: Option<&[u8]>) -> Result<(Address, [u8; 32]), RpcError> {
    #[derive(Deserialize)]
    struct Named {
        address: Bytes<20>,
        index: Slot,
        #[serde(alias = "blockId", rename = "block_id")]
        _block: Option<Block>,
    }
    read(raw, |named: Named| (named.address.0, named.index.0), |mut params| {
        let address = params.next::<Bytes<20>>()?.0;
        let slot = params.next::<Slot>()?.0;
        params.read::<Option<Block>>()?;
        Ok((address, slot))
    })
}
