//! Adapted from alloy-genesis (MIT OR Apache-2.0, see ../../LICENSE-alloy-MIT): the genesis data that node #115 reads at 0x5bcd9f0 and 0x5bcf8c0.
//! Field names, types and part of the methods are upstream's. The offsets were checked against the target.
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_trie::{TrieAccount, EMPTY_ROOT_HASH, KECCAK_EMPTY};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlobParams {
    pub target_blob_count: u64,
    pub max_blob_count: u64,
    pub update_fraction: u128,
    pub min_blob_fee: u128,
    pub max_blobs_per_tx: u64,
    pub blob_base_cost: u64,
}

impl BlobParams {
    pub const fn cancun() -> Self {
        Self {
            target_blob_count: 3,
            max_blob_count: 6,
            update_fraction: 3_338_477,
            min_blob_fee: 1,
            max_blobs_per_tx: 6,
            blob_base_cost: 0,
        }
    }
    pub const fn prague() -> Self {
        Self {
            target_blob_count: 6,
            max_blob_count: 9,
            update_fraction: 5_007_716,
            min_blob_fee: 1,
            max_blobs_per_tx: 9,
            blob_base_cost: 0,
        }
    }
    pub const fn osaka() -> Self {
        Self {
            target_blob_count: 6,
            max_blob_count: 9,
            update_fraction: 5_007_716,
            min_blob_fee: 1,
            max_blobs_per_tx: 6,
            blob_base_cost: 1 << 13,
        }
    }
}

pub enum Value {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

#[derive(Default)]
pub struct OtherFields {
    pub inner: BTreeMap<String, Value>,
}

#[derive(Default)]
pub struct EthashConfig {}

#[derive(Default)]
pub struct CliqueConfig {
    pub period: Option<u64>,
    pub epoch: Option<u64>,
}

#[derive(Default)]
pub struct ParliaConfig {
    pub period: Option<u64>,
    pub epoch: Option<u64>,
}

pub struct ChainConfig {
    pub chain_id: u64,
    pub homestead_block: Option<u64>,
    pub dao_fork_block: Option<u64>,
    pub dao_fork_support: bool,
    pub eip150_block: Option<u64>,
    pub eip155_block: Option<u64>,
    pub eip158_block: Option<u64>,
    pub byzantium_block: Option<u64>,
    pub constantinople_block: Option<u64>,
    pub petersburg_block: Option<u64>,
    pub istanbul_block: Option<u64>,
    pub muir_glacier_block: Option<u64>,
    pub berlin_block: Option<u64>,
    pub london_block: Option<u64>,
    pub arrow_glacier_block: Option<u64>,
    pub gray_glacier_block: Option<u64>,
    pub merge_netsplit_block: Option<u64>,
    pub shanghai_time: Option<u64>,
    pub cancun_time: Option<u64>,
    pub prague_time: Option<u64>,
    pub osaka_time: Option<u64>,
    pub bpo1_time: Option<u64>,
    pub bpo2_time: Option<u64>,
    pub bpo3_time: Option<u64>,
    pub bpo4_time: Option<u64>,
    pub bpo5_time: Option<u64>,
    pub time_x: Option<u64>,
    pub time_y: Option<u64>,
    pub terminal_total_difficulty: Option<U256>,
    pub terminal_total_difficulty_passed: bool,
    pub ethash: Option<EthashConfig>,
    pub clique: Option<CliqueConfig>,
    pub parlia: Option<ParliaConfig>,
    pub extra_fields: OtherFields,
    pub deposit_contract_address: Option<Address>,
    pub blob_schedule: BTreeMap<String, BlobParams>,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            chain_id: 1,
            homestead_block: None,
            dao_fork_block: None,
            dao_fork_support: false,
            eip150_block: None,
            eip155_block: None,
            eip158_block: None,
            byzantium_block: None,
            constantinople_block: None,
            petersburg_block: None,
            istanbul_block: None,
            muir_glacier_block: None,
            berlin_block: None,
            london_block: None,
            arrow_glacier_block: None,
            gray_glacier_block: None,
            merge_netsplit_block: None,
            shanghai_time: None,
            cancun_time: None,
            prague_time: None,
            osaka_time: None,
            bpo1_time: None,
            bpo2_time: None,
            bpo3_time: None,
            bpo4_time: None,
            bpo5_time: None,
            time_x: None,
            time_y: None,
            terminal_total_difficulty: None,
            terminal_total_difficulty_passed: false,
            ethash: None,
            clique: None,
            parlia: None,
            extra_fields: Default::default(),
            deposit_contract_address: None,
            blob_schedule: Default::default(),
        }
    }
}

#[derive(Clone, Default)]
pub struct GenesisAccount {
    pub nonce: Option<u64>,
    pub balance: U256,
    pub code: Option<Bytes>,
    pub storage: Option<BTreeMap<B256, B256>>,
    pub private_key: Option<B256>,
}

#[derive(Default)]
pub struct Genesis {
    pub config: ChainConfig,
    pub nonce: u64,
    pub timestamp: u64,
    pub extra_data: Bytes,
    pub gas_limit: u64,
    pub difficulty: U256,
    pub mix_hash: B256,
    pub coinbase: Address,
    pub alloc: BTreeMap<Address, GenesisAccount>,
    pub base_fee_per_gas: Option<u128>,
    pub excess_blob_gas: Option<u64>,
    pub blob_gas_used: Option<u64>,
    pub number: Option<u64>,
    pub parent_hash: Option<B256>,
}


impl From<GenesisAccount> for TrieAccount {
    fn from(account: GenesisAccount) -> Self {
        let storage_root = account
            .storage
            .map(|storage| {
                alloy_trie::root::storage_root_unhashed(
                    storage.into_iter().filter(|(_, value)| !value.is_zero()).map(|(slot, value)| (slot, U256::from_be_bytes(*value))),
                )
            })
            .unwrap_or(EMPTY_ROOT_HASH);
        Self {
            nonce: account.nonce.unwrap_or_default(),
            balance: account.balance,
            storage_root,
            code_hash: account.code.map_or(KECCAK_EMPTY, keccak256),
        }
    }
}
