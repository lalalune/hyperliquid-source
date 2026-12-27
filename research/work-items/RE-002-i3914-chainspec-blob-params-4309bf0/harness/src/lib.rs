//! Harness of the node #115 chain-spec builder at 0x5bccf90 (2,645 bytes, `z_forks/reth-chainspec/src/spec.rs`).
//! Its functions and types follow published reth and alloy source (MIT OR Apache-2.0); see the packet README.
//! RE-002-i3914 adds ChainSpec::blob_params_at_timestamp (0x4309bf0, 915 bytes) to spec.rs.

pub mod types;

#[path = "../z_forks/reth-chainspec/src/spec.rs"]
pub mod spec;

unsafe extern "Rust" {
    /// Genesis header maker, reached through a GOT slot in #115.
    #[link_name = "chainspec_make_genesis_header"]
    pub fn make_genesis_header(genesis: &types::Genesis, hardforks: &types::ChainHardforks) -> types::Header;
    /// Header hash, reached through a GOT slot from the sealing helper.
    #[link_name = "chainspec_hash_slow"]
    pub fn hash_slow(header: &types::Header) -> types::B256;
}

// Offsets observed in #115: the builder's genesis niche at +0, chain at +0x370 and hardforks at
// +0x380 (map root +0x398); the 0x870-byte spec's fields as stored by 0x5bccf90; the 0x300-byte
// header the default seal (0x5bd43f0) and new_unhashed copy; the 56-byte condition with its TTD
// fields at +0x10/+0x18 and None niche 6; BlobParams words as stored for Cancun/Prague/Osaka.
const _: () = {
    use std::mem::{offset_of as o, size_of as s};
    use types::*;
    assert!(s::<ChainSpecBuilder>() == 0x3b0 && s::<Option<Genesis>>() == 0x370);
    assert!(o!(ChainSpecBuilder, genesis) == 0 && o!(ChainSpecBuilder, chain) == 0x370);
    assert!(o!(ChainSpecBuilder, hardforks) == 0x380 && o!(ChainHardforks, map) == 0x18);
    assert!(s::<ChainSpec>() == 0x870 && o!(ChainSpec, genesis) == 0 && o!(ChainSpec, chain) == 0x370);
    assert!(o!(ChainSpec, genesis_header) == 0x380 && o!(ChainSpec, paris_block_and_final_difficulty) == 0x6b0);
    assert!(o!(ChainSpec, base_fee_params) == 0x6e0 && o!(ChainSpec, hardforks) == 0x710);
    assert!(o!(ChainSpec, blob_params) == 0x740 && o!(ChainSpec, deposit_contract) == 0x820);
    assert!(o!(ChainSpec, prune_delete_limit) == 0x868);
    assert!(s::<SealedHeader>() == 0x330 && o!(SealedHeader, hash) == 0x300 && s::<Header>() == 0x300);
    assert!(o!(Header, extra_data) == 0x40 && o!(Header, ommers_hash) == 0x80 && o!(Header, beneficiary) == 0x268);
    assert!(o!(Header, withdrawals_root) == 0x27c && o!(Header, hash_x) == 0x2df && o!(Header, word_x) == 0x30);
    assert!(o!(Genesis, extra_data) == 0x50 && o!(Genesis, config) == 0xb0 && o!(Genesis, alloc) == 0x320);
    assert!(o!(Genesis, coinbase) == 0x338 && o!(Genesis, parent_hash) == 0x34c);
    assert!(o!(ChainConfig, chain_id) == 0x208 && o!(ChainConfig, extra_fields) == 0x210);
    assert!(o!(ChainConfig, blob_schedule) == 0x228 && o!(ChainConfig, clique) == 0x1c8);
    assert!(s::<ForkCondition>() == 0x38 && s::<(Box<dyn Hardfork>, ForkCondition)>() == 0x48);
    assert!(s::<BlobParams>() == 0x40 && o!(BlobParams, update_fraction) == 0 && o!(BlobParams, target_blob_count) == 0x20);
    assert!(s::<BlobScheduleBlobParams>() == 0xe0 && s::<BaseFeeParamsKind>() == 0x30);
    assert!(s::<Option<DepositContract>>() == 0x48 && s::<GenesisAccount>() == 0x98);
};
