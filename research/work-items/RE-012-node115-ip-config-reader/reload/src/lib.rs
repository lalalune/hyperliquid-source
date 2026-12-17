//! The reload path (0x57d32a0) instantiates the reader in its own unit (0x50dd140)
//! with its own structure decoder (0x526d450 next to 0x477ad40).
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct AlertConfig {
    pub bucket_limit_mult_threshold: u64,
}

/// IpConfigFile::load as reached from the multiplier refresh.
#[inline(never)]
pub fn load(path: &str) -> anyhow::Result<u64> {
    model::read_from_file::<AlertConfig>(path).map(|config| config.bucket_limit_mult_threshold)
}
