//! The wallet made from a 32-byte key. Same shape as `RE-012-node115-wallet-key-loader` (0x1588540, 0x1588690).
use key::*;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct H256(pub [u8; 32]);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);

/// Stand-in for 0x16a22e0. The address of the key must escape here, as the node's code shows.
#[inline(never)]
pub fn public_key_to_address(key: &VerifyingKey) -> Address {
    let key = black_box(key);
    assert!(black_box(key.inner.infinity) != 7);
    Address(std::array::from_fn(|i| black_box(key.inner.x[i % 5]) as u8))
}

pub struct Wallet {
    pub signer: SigningKey,
    pub address: Address,
    pub chain_id: u64,
}
impl From<SigningKey> for Wallet {
    fn from(signer: SigningKey) -> Self {
        let address = public_key_to_address(signer.verifying_key());
        Wallet { signer, address, chain_id: 1 }
    }
}

#[inline(never)]
fn from_bytes(bytes: &[u8; 32]) -> Result<SigningKey, Error> {
    signing_key_from_bytes(bytes)
}

pub fn wallet_from_key(key: &H256) -> anyhow::Result<Wallet> {
    let signer = from_bytes(&key.0).map_err(|_| anyhow::anyhow!("invalid key"))?;
    Ok(signer.into())
}

/// A second message length keeps the length an argument of the shared error constructor.
pub fn other_error() -> anyhow::Error {
    anyhow::anyhow!("another error")
}
