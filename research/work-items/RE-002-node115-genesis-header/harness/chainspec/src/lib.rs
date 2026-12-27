//! Adapted from reth (crates/chainspec/src/spec.rs, MIT OR Apache-2.0, see ../../LICENSE-reth-MIT): the genesis header maker at 0x5bcd9f0 and its state root 0x5bcf8c0.
pub mod types;
use alloy_primitives::{B256};
use alloy_trie::root::state_root_ref_unhashed;
use genesis::*;
pub use types::*;

unsafe extern "Rust" {
    #[link_name = "chainspec_hash_slow"]
    fn hash_slow(header: &Header) -> B256;
}

pub const INITIAL_BASE_FEE: u64 = 1_000_000_000;

pub fn make_genesis_header(genesis: &Genesis, hardforks: &ChainHardforks) -> Header {
    let base_fee_per_gas = hardforks
        .fork(EthereumHardfork::London)
        .active_at_block(0)
        .then(|| genesis.base_fee_per_gas.map(|fee| fee as u64).unwrap_or(INITIAL_BASE_FEE));
    let withdrawals_root =
        hardforks.fork(EthereumHardfork::Shanghai).active_at_timestamp(genesis.timestamp).then_some(alloy_trie::EMPTY_ROOT_HASH);
    let (parent_beacon_block_root, blob_gas_used, excess_blob_gas) =
        if hardforks.fork(EthereumHardfork::Cancun).active_at_timestamp(genesis.timestamp) {
            let blob_gas_used = genesis.blob_gas_used.unwrap_or(0);
            let excess_blob_gas = genesis.excess_blob_gas.unwrap_or(0);
            (Some(B256::ZERO), Some(blob_gas_used), Some(excess_blob_gas))
        } else {
            (None, None, None)
        };
    let requests_hash =
        hardforks.fork(EthereumHardfork::Prague).active_at_timestamp(genesis.timestamp).then_some(EMPTY_REQUESTS_HASH);
    let hash_x = hardforks
        .fork(EthereumHardfork::Amsterdam)
        .active_at_timestamp(genesis.timestamp)
        .then_some(EMPTY_BLOCK_ACCESS_LIST_HASH);
    let word_x = hardforks.fork(EthereumHardfork::Amsterdam).active_at_timestamp(genesis.timestamp).then_some(0);
    Header {
        number: genesis.number.unwrap_or_default(),
        parent_hash: genesis.parent_hash.unwrap_or_default(),
        gas_limit: genesis.gas_limit,
        difficulty: genesis.difficulty,
        nonce: genesis.nonce.into(),
        extra_data: genesis.extra_data.clone(),
        state_root: state_root_ref_unhashed(&genesis.alloc),
        timestamp: genesis.timestamp,
        mix_hash: genesis.mix_hash,
        beneficiary: genesis.coinbase,
        base_fee_per_gas,
        withdrawals_root,
        parent_beacon_block_root,
        blob_gas_used,
        excess_blob_gas,
        requests_hash,
        hash_x,
        word_x,
        ..Default::default()
    }
}

impl ChainSpecBuilder {
    pub fn build(self) -> ChainSpec {
        let paris_block_and_final_difficulty = {
            self.hardforks.get(EthereumHardfork::Paris).and_then(|cond| {
                if let ForkCondition::TTD { total_difficulty, activation_block_number, .. } = cond {
                    Some((activation_block_number, total_difficulty))
                } else {
                    None
                }
            })
        };
        let genesis = self.genesis.expect("The genesis is required");
        ChainSpec {
            chain: self.chain.expect("The chain is required"),
            genesis_header: SealedHeader::new_unhashed(make_genesis_header(&genesis, &self.hardforks)),
            genesis,
            hardforks: self.hardforks,
            paris_block_and_final_difficulty,
            deposit_contract: None,
            ..Default::default()
        }
    }
}
