#![forbid(unsafe_code)]
use std::hint::black_box;
use zeroize::{DefaultIsZeroes, Zeroize};

#[derive(Debug)]
pub struct ParseErr(pub [u64; 2]);

pub struct EcdsaErr(pub Option<Box<dyn std::error::Error + Send + Sync>>);

#[derive(Copy, Clone, Default)]
pub struct Scalar(pub [u64; 4]);
impl DefaultIsZeroes for Scalar {}

pub struct SecretKey(pub Scalar);
impl Drop for SecretKey {
    #[inline]
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub struct SigningKey {
    pub secret: SecretKey,
    pub verifying: [u64; 11],
}

pub struct LocalWallet {
    pub signer: SigningKey,
    pub address: [u8; 20],
    pub chain_id: u64,
}

#[inline(never)]
pub fn parse_h256(s: &str) -> Result<[u8; 32], ParseErr> {
    black_box(s);
    black_box(Err(ParseErr([0; 2])))
}

#[inline(never)]
pub fn vk_to_address(vk: &[u64; 11]) -> [u8; 20] {
    black_box(vk);
    black_box([0u8; 20])
}
