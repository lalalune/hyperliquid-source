//! The `block_overrides` parameter of `eth_call`, as #115 reads it (`0x2b86ec0`, fields
//! `0x299e410`) and applies it to the block environment (`0x2a09bbf..0x2a0a31d`).
//!
//! Unknown keys are ignored, a repeated field is an error even when it is `null`, and an array
//! gives the fields in order. A quantity is an unsigned JSON integer or text in the grammar of
//! `evm_rpc::storage_slot_text`; the keys of `blockHash` are decimal only. `difficulty` has no
//! effect after the merge and `beaconRoot` is not read by #115. Vectors:
//! `RE-012-i11361-simulation-context`.

use std::collections::BTreeMap;
use std::fmt;

use evm::interpreter::BlockContext;
use evm::{B256, U256};
use evm_rpc::handlers::storage_slot_text::decode_storage_slot_text;
use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::Deserialize;

/// Unsigned 256-bit quantity.
pub(super) struct Quantity(pub(super) U256);

impl<'de> Deserialize<'de> for Quantity {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Quantity;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an unsigned quantity")
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Quantity, E> {
                Ok(Quantity(U256::from_u64(value)))
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Quantity, E> {
                // The storage-slot reader takes 64 bare digits as hex first; a quantity has no
                // such form. A leading zero digit keeps the value and avoids that length.
                let padded = match (text.len(), text.get(..2)) {
                    (64, Some(radix @ ("0b" | "0B"))) => format!("{radix}0{}", &text[2..]),
                    (64, Some("0x" | "0X" | "0o" | "0O")) => text.to_string(),
                    (64, _) => format!("0{text}"),
                    _ => text.to_string(),
                };
                decode_storage_slot_text(&padded)
                    .map(|word| Quantity(U256::from_be_bytes(word)))
                    .map_err(|_| E::custom("invalid quantity"))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Quantity that must fit 64 bits.
pub(super) struct Quantity64(pub(super) u64);

impl<'de> Deserialize<'de> for Quantity64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let Quantity(value) = Quantity::deserialize(deserializer)?;
        value.to_u64().map(Quantity64).ok_or_else(|| de::Error::custom("quantity above 64 bits"))
    }
}

/// `N` bytes as hex text of that exact length with an optional `0x`, or as a JSON array.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Fixed<const N: usize>(pub(super) [u8; N]);

impl<'de, const N: usize> Deserialize<'de> for Fixed<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for V<N> {
            type Value = Fixed<N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{N} bytes of hex text")
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Fixed<N>, E> {
                let digits = text.strip_prefix("0x").unwrap_or(text).as_bytes();
                if digits.len() != 2 * N {
                    return Err(E::custom("wrong hex length"));
                }
                let nibble = |byte: u8| char::from(byte).to_digit(16);
                let mut out = [0; N];
                for (slot, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
                    let (Some(high), Some(low)) = (nibble(pair[0]), nibble(pair[1])) else {
                        return Err(E::custom("invalid hex digit"));
                    };
                    *slot = (high << 4 | low) as u8;
                }
                Ok(Fixed(out))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Fixed<N>, A::Error> {
                let mut out = [0; N];
                for (n, slot) in out.iter_mut().enumerate() {
                    *slot = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(n, &self))?;
                }
                Ok(Fixed(out))
            }
        }
        deserializer.deserialize_any(V::<N>)
    }
}

/// Fields in the order of the array form.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct BlockOverrides {
    #[serde(alias = "blockNumber")]
    number: Option<Quantity>,
    difficulty: Option<Quantity>,
    #[serde(alias = "timestamp")]
    time: Option<Quantity64>,
    gas_limit: Option<Quantity64>,
    #[serde(alias = "feeRecipient")]
    coinbase: Option<Fixed<20>>,
    #[serde(alias = "prevRandao")]
    random: Option<Fixed<32>>,
    #[serde(alias = "baseFeePerGas")]
    base_fee: Option<Quantity>,
    blob_base_fee: Option<Quantity>,
    #[serde(alias = "parentBeaconBlockRoot")]
    beacon_root: Option<Fixed<32>>,
    block_hash: Option<BTreeMap<u64, Fixed<32>>>,
}

impl BlockOverrides {
    /// Apply every field that is present. Returns the replaced block hashes, or `None` for a
    /// block number above 64 bits, which `BlockContext` cannot hold.
    pub(super) fn apply(&self, block: &mut BlockContext) -> Option<BTreeMap<u64, B256>> {
        let _ = (&self.difficulty, &self.beacon_root);
        if let Some(Quantity(number)) = &self.number {
            block.number = number.to_u64()?;
        }
        if let Some(Quantity64(time)) = self.time {
            block.timestamp = time;
        }
        if let Some(Quantity64(gas_limit)) = self.gas_limit {
            block.gas_limit = gas_limit;
        }
        if let Some(Fixed(coinbase)) = self.coinbase {
            block.coinbase = coinbase;
        }
        if let Some(Fixed(random)) = self.random {
            block.prevrandao = random;
        }
        if let Some(Quantity(fee)) = &self.base_fee {
            // 0x2a0a278..0x2a0a2a0: above 64 bits the fee is 2^64 - 1.
            block.base_fee = U256::from_u64(fee.to_u64().unwrap_or(u64::MAX));
        }
        if let Some(Quantity(fee)) = &self.blob_base_fee {
            // 0x2a0a2c6..0x2a0a30d: above 128 bits the fee is 2^128 - 1.
            block.blob_base_fee = (*fee).min(U256::from_u128(u128::MAX));
        }
        let hashes = self.block_hash.iter().flatten();
        Some(hashes.map(|(number, Fixed(hash))| (*number, *hash)).collect())
    }
}
