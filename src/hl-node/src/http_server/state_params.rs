//! Parameters of the `/evm` methods that read an account, a block or a transaction, and the parts
//! that `call_params` shares with them.
//!
//! #115 reads an array one element at a time and leaves what follows the last one it needs. Every
//! refusal has the text of its decoder as `data`. The texts are those of `alloy`'s readers, compared
//! with the replies of #115 in `RE-012-i11361-evm-state-replies` and `RE-012-i11361-evm-read-params`.

use std::fmt;

use evm::U256;
use evm_rpc::handlers::storage_slot_text::decode_storage_slot_text;
use evm_rpc::{NumberSelector, parse_number_text};
use serde::Deserialize;
use serde::de::{Deserializer, Error, MapAccess, SeqAccess, Unexpected, Visitor};
use serde_json::Value;

use super::rpc_params::RpcError;

pub(super) type Address = [u8; 20];
pub(super) type Hash = [u8; 32];

/// `N` bytes as hexadecimal text, `0x` being optional, or as an array of numbers.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Bytes<const N: usize>(pub(super) [u8; N]);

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

/// Any number of bytes as hexadecimal text, `0x` being optional, or as an array of numbers.
pub(super) struct Data(pub(super) Vec<u8>);

impl<'de> Deserialize<'de> for Data {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Data;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a variable number of bytes represented as a hex string, an array of u8, or raw bytes")
            }
            fn visit_str<E: Error>(self, text: &str) -> Result<Self::Value, E> {
                evm_rpc::decode_raw_tx_hex(text.as_bytes())
                    .map(Data)
                    .map_err(|_| E::invalid_value(Unexpected::Str(text), &"a valid hex string"))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = seq.next_element()? {
                    bytes.push(byte);
                }
                Ok(Data(bytes))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// An unsigned number of `BYTES` bytes: a JSON integer, or text with an optional base prefix.
pub(super) struct Quantity<const BYTES: usize>(pub(super) U256);

impl Quantity<8> {
    pub(super) fn get(&self) -> u64 {
        self.0.to_u64().expect("8 bytes were read")
    }
}

impl<'de, const BYTES: usize> Deserialize<'de> for Quantity<BYTES> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<const BYTES: usize>;
        impl<const BYTES: usize> V<BYTES> {
            fn fit(word: U256) -> Option<Quantity<BYTES>> {
                word.to_be_bytes()[..32 - BYTES].iter().all(|&byte| byte == 0).then_some(Quantity(word))
            }
        }
        impl<const BYTES: usize> Visitor<'_> for V<BYTES> {
            type Value = Quantity<BYTES>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a {BYTES} byte hex string")
            }
            fn visit_u64<E: Error>(self, value: u64) -> Result<Self::Value, E> {
                Self::fit(U256::from_u64(value)).ok_or_else(|| E::invalid_value(Unexpected::Unsigned(value), &self))
            }
            fn visit_str<E: Error>(self, text: &str) -> Result<Self::Value, E> {
                // The storage-slot reader takes 64 bare digits as hex first; a quantity has no
                // such form. A leading zero digit keeps the value and avoids that length.
                let padded = match (text.len(), text.get(..2)) {
                    (64, Some(radix @ ("0b" | "0B"))) => format!("{radix}0{}", &text[2..]),
                    (64, Some("0x" | "0X" | "0o" | "0O")) => text.to_string(),
                    (64, _) => format!("0{text}"),
                    _ => text.to_string(),
                };
                let word = decode_storage_slot_text(&padded).ok().map(U256::from_be_bytes);
                word.and_then(Self::fit).ok_or_else(|| E::invalid_value(Unexpected::Str(text), &self))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// A block number or tag.
pub(super) struct BlockNumber(pub(super) NumberSelector);

fn block_number(text: &str) -> Result<NumberSelector, &'static str> {
    use evm_rpc::BlockNumberParseError as E;
    parse_number_text(text).map_err(|error| match error {
        E::Unrecognized => "hex string without 0x prefix",
        E::EmptyNumber => "cannot parse integer from empty string",
        E::InvalidDigit => "invalid digit found in string",
        E::Overflow => "number too large to fit in target type",
    })
}

impl<'de> Deserialize<'de> for BlockNumber {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        block_number(&String::deserialize(deserializer)?).map(Self).map_err(D::Error::custom)
    }
}

/// A block number, tag or hash, or the object of EIP-1898.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Block {
    Number(NumberSelector),
    Hash(Hash),
}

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
                    hex_bytes(text).map(Block::Hash).map_err(E::custom)
                } else {
                    block_number(text).map(Block::Number).map_err(E::custom)
                }
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let (mut block, mut canonical) = (None, false);
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "blockNumber" if block.is_some() => return Err(A::Error::duplicate_field("blockNumber")),
                        "blockNumber" if canonical => {
                            return Err(A::Error::custom("Non-valid require_canonical field"));
                        }
                        "blockNumber" => {
                            block = Some(Block::Number(map.next_value::<BlockNumber>()?.0));
                        }
                        "blockHash" if block.is_some() => return Err(A::Error::duplicate_field("blockHash")),
                        "blockHash" => {
                            block = Some(Block::Hash(map.next_value::<Bytes<32>>()?.0));
                        }
                        "requireCanonical" if canonical || matches!(block, Some(Block::Number(_))) => {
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
                block.ok_or_else(|| {
                    A::Error::custom("Expected `blockNumber` or `blockHash` with `requireCanonical` optionally")
                })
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

/// The place of a transaction in its block: a number, or its text in either base.
struct Index(usize);

impl<'de> Deserialize<'de> for Index {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Index;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("hex-encoded or decimal index")
            }
            fn visit_u64<E: Error>(self, index: u64) -> Result<Self::Value, E> {
                Ok(Index(index as usize))
            }
            fn visit_str<E: Error>(self, text: &str) -> Result<Self::Value, E> {
                let (index, kind) = match text.strip_prefix("0x") {
                    Some(digits) => (usize::from_str_radix(digits, 16), "hex encoded index value"),
                    None => (text.parse(), "numeric index"),
                };
                index.map(Index).map_err(|error| E::custom(format!("Failed to parse {kind}: {error}")))
            }
        }
        deserializer.deserialize_any(V)
    }
}

fn refused(error: impl ToString) -> RpcError {
    RpcError::RefusedParams(error.to_string())
}

/// The elements of an array of parameters. A value that is not read is not checked.
pub(super) struct Positional<'a>(&'a str);

impl<'a> Positional<'a> {
    pub(super) fn read<T: Deserialize<'a>>(&mut self) -> Result<Option<T>, RpcError> {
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

    pub(super) fn next<T: Deserialize<'a>>(&mut self) -> Result<T, RpcError> {
        self.read()?.ok_or(RpcError::MissingParams)
    }
}

/// Reads the parameters with `named` from an object and with `positional` from anything else.
pub(super) fn read<'a, T: Deserialize<'a>, R>(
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

/// `eth_getBlockByNumber`: the block and whether to give whole transactions.
pub(super) fn number_and_full(raw: Option<&[u8]>) -> Result<(NumberSelector, bool), RpcError> {
    #[derive(Deserialize)]
    struct Named {
        number: BlockNumber,
        full: bool,
    }
    read(raw, |named: Named| (named.number.0, named.full), |mut params| {
        Ok((params.next::<BlockNumber>()?.0, params.next()?))
    })
}

/// `eth_getBlockByHash`: as `number_and_full`.
pub(super) fn hash_and_full(raw: Option<&[u8]>) -> Result<(Hash, bool), RpcError> {
    #[derive(Deserialize)]
    struct Named {
        hash: Bytes<32>,
        full: bool,
    }
    read(raw, |named: Named| (named.hash.0, named.full), |mut params| {
        Ok((params.next::<Bytes<32>>()?.0, params.next()?))
    })
}

/// `eth_getBlockTransactionCountByNumber` and `eth_getSystemTxsByBlockNumber`.
pub(super) fn number(raw: Option<&[u8]>) -> Result<NumberSelector, RpcError> {
    #[derive(Deserialize)]
    struct Named {
        number: BlockNumber,
    }
    read(raw, |named: Named| named.number.0, |mut params| Ok(params.next::<BlockNumber>()?.0))
}

/// `eth_getBlockTransactionCountByHash`, `eth_getSystemTxsByBlockHash`, `eth_getTransactionByHash`
/// and `eth_getTransactionReceipt`.
pub(super) fn hash(raw: Option<&[u8]>) -> Result<Hash, RpcError> {
    #[derive(Deserialize)]
    struct Named {
        hash: Bytes<32>,
    }
    read(raw, |named: Named| named.hash.0, |mut params| Ok(params.next::<Bytes<32>>()?.0))
}

/// `eth_getBlockReceipts`.
pub(super) fn block(raw: Option<&[u8]>) -> Result<Block, RpcError> {
    #[derive(Deserialize)]
    struct Named {
        #[serde(alias = "blockId")]
        block_id: Block,
    }
    read(raw, |named: Named| named.block_id, |mut params| params.next())
}

/// `eth_getTransactionByBlockNumberAndIndex`.
pub(super) fn number_and_index(raw: Option<&[u8]>) -> Result<(NumberSelector, usize), RpcError> {
    #[derive(Deserialize)]
    struct Named {
        number: BlockNumber,
        index: Index,
    }
    read(raw, |named: Named| (named.number.0, named.index.0), |mut params| {
        Ok((params.next::<BlockNumber>()?.0, params.next::<Index>()?.0))
    })
}

/// `eth_getTransactionByBlockHashAndIndex`.
pub(super) fn hash_and_index(raw: Option<&[u8]>) -> Result<(Hash, usize), RpcError> {
    #[derive(Deserialize)]
    struct Named {
        hash: Bytes<32>,
        index: Index,
    }
    read(raw, |named: Named| (named.hash.0, named.index.0), |mut params| {
        Ok((params.next::<Bytes<32>>()?.0, params.next::<Index>()?.0))
    })
}
