//! Layout model of the reth-chainspec / alloy-genesis types that node #115 0x4345010 builds.
//! Kept in its own crate so that its non-inline functions reach the probe only through ThinLTO.

pub mod types;

unsafe extern "Rust" {
    /// alloy-chains NamedChain lookup, GOT slot 0x64df740 -> 0x141eda0.
    #[link_name = "chainspec_named_from_id"]
    pub fn named_chain_from_id(id: u64) -> Option<types::NamedChain>;
    /// Builder step that activates every fork up to Shanghai, GOT slot 0x64ea6f8 -> 0x5bcc8d0.
    #[link_name = "chainspec_shanghai_activated"]
    pub fn shanghai_activated(builder: types::ChainSpecBuilder) -> types::ChainSpecBuilder;
    /// ChainSpecBuilder::build, GOT slot 0x64ea700 -> 0x5bccf90.
    #[link_name = "chainspec_build"]
    pub fn build(builder: types::ChainSpecBuilder) -> types::ChainSpec;
    /// Header hash used by the default sealed header.
    #[link_name = "chainspec_hash_slow"]
    pub fn hash_slow(header: &types::Header) -> types::B256;
}
