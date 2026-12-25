//! The `block_overrides` parameter of `eth_call`, as #115 reads it (`0x2b86ec0`, fields
//! `0x299e410`) and applies it to the block environment (`0x2a09bbf..0x2a0a31d`).
//!
//! Unknown keys are ignored, a repeated field is an error even when it is `null`, and an array
//! gives the fields in order. The keys of `blockHash` are decimal only. `difficulty` has no
//! effect after the merge and `beaconRoot` is not read by #115. Vectors:
//! `RE-012-i11361-simulation-context`.

use std::collections::BTreeMap;

use evm::interpreter::BlockContext;
use evm::{B256, U256};
use serde::Deserialize;

use super::state_params::{Bytes, Quantity};

/// Fields in the order of the array form.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct BlockOverrides {
    #[serde(alias = "blockNumber")]
    number: Option<Quantity<32>>,
    difficulty: Option<Quantity<32>>,
    #[serde(alias = "timestamp")]
    time: Option<Quantity<8>>,
    gas_limit: Option<Quantity<8>>,
    #[serde(alias = "feeRecipient")]
    coinbase: Option<Bytes<20>>,
    #[serde(alias = "prevRandao")]
    random: Option<Bytes<32>>,
    #[serde(alias = "baseFeePerGas")]
    base_fee: Option<Quantity<32>>,
    blob_base_fee: Option<Quantity<32>>,
    #[serde(alias = "parentBeaconBlockRoot")]
    beacon_root: Option<Bytes<32>>,
    block_hash: Option<BTreeMap<u64, Bytes<32>>>,
}

impl BlockOverrides {
    /// Apply every field that is present. Returns the replaced block hashes, or `None` for a
    /// block number above 64 bits, which `BlockContext` cannot hold.
    pub(super) fn apply(&self, block: &mut BlockContext) -> Option<BTreeMap<u64, B256>> {
        let _ = (&self.difficulty, &self.beacon_root);
        if let Some(Quantity(number)) = &self.number {
            block.number = number.to_u64()?;
        }
        if let Some(time) = &self.time {
            block.timestamp = time.get();
        }
        if let Some(gas_limit) = &self.gas_limit {
            block.gas_limit = gas_limit.get();
        }
        if let Some(Bytes(coinbase)) = self.coinbase {
            block.coinbase = coinbase;
        }
        if let Some(Bytes(random)) = self.random {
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
        Some(hashes.map(|(number, Bytes(hash))| (*number, *hash)).collect())
    }
}
