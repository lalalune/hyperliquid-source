use ecore::*;
use kk::*;

#[inline(never)]
fn from_bytes(bytes: &[u8; 32]) -> Result<SigningKey, Error> {
    signing_key_from_bytes(bytes)
}

pub fn wallet_from_key(key: &H256) -> anyhow::Result<Wallet> {
    let signer = from_bytes(&key.0).map_err(|_| anyhow::anyhow!("invalid key"))?;
    Ok(signer.into())
}

pub fn other_error() -> anyhow::Error {
    anyhow::anyhow!("another error")
}
