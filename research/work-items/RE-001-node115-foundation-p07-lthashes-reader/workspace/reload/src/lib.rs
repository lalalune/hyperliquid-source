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

pub struct RawHash(pub [u8; 2048]);
impl<'de> Deserialize<'de> for RawHash {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v: Vec<u8> = Deserialize::deserialize(d)?;
        let mut out = [0u8; 2048];
        let n = v.len().min(2048);
        out[..n].copy_from_slice(&v[..n]);
        Ok(RawHash(out))
    }
}
#[derive(Deserialize)]
pub struct LtHash { pub n_elements: u64, pub n_bytes: u64, pub hash: RawHash }
#[derive(Deserialize)]
pub struct LtHashes { pub accounts_hash: LtHash, pub contracts_hash: LtHash, pub storage_hash: LtHash }

#[inline(never)]
pub fn load_lt(path: &str) -> anyhow::Result<u64> {
    let v = model::read_from_file::<LtHashes>(path)?;
    let v = std::hint::black_box(v);
    Ok(v.accounts_hash.n_elements ^ v.storage_hash.n_bytes ^ u64::from(v.contracts_hash.hash.0[0]))
}
