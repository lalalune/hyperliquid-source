//! MIT. See types.rs.
pub mod types;

unsafe extern "Rust" {
    /// Activates every fork up to Shanghai, slot 0x64ea6f8 -> 0x5bcc8d0.
    #[link_name = "chainspec_shanghai_activated"]
    pub fn shanghai_activated(builder: types::ChainSpecBuilder) -> types::ChainSpecBuilder;
    /// Builds the specification, slot 0x64ea700 -> 0x5bccf90.
    #[link_name = "chainspec_build"]
    pub fn build(builder: types::ChainSpecBuilder) -> types::ChainSpec;
    #[link_name = "chainspec_hash_slow"]
    pub fn hash_slow(header: &types::Header) -> types::B256;
}
