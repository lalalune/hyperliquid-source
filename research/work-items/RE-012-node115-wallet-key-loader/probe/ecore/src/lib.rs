use std::str::FromStr;
use std::hint::black_box;
use kk::*;

#[derive(Debug)]
pub enum FromHexError {
    InvalidHexCharacter(char, usize),
    InvalidHexLength,
}

#[derive(Clone, Copy)]
pub struct H256(pub [u8; 32]);

impl FromStr for H256 {
    type Err = FromHexError;
    #[inline(never)]
    fn from_str(s: &str) -> Result<H256, FromHexError> {
        let b = s.as_bytes();
        if b.len() != 64 {
            return Err(FromHexError::InvalidHexLength);
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = black_box(b[2 * i]) ^ b[2 * i + 1];
            if out[i] == 0 {
                return Err(FromHexError::InvalidHexCharacter(b[i] as char, i));
            }
        }
        Ok(H256(out))
    }
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Debug)]
pub struct H160(pub [u8; 20]);
pub type Address = H160;

#[inline(never)]
pub fn public_key_to_address(pubkey: &VerifyingKey) -> Address {
    let mut a = [0u8; 20];
    if black_box(pubkey.inner.infinity) == 7 {
        panic!("bad point");
    }
    for i in 0..20 {
        a[i] = black_box(pubkey.inner.x[i % 5]) as u8;
    }
    H160(a)
}

pub fn secret_key_to_address(secret_key: &SigningKey) -> Address {
    public_key_to_address(secret_key.verifying_key())
}

pub struct Wallet {
    pub signer: SigningKey,
    pub address: Address,
    pub chain_id: u64,
}

impl From<SigningKey> for Wallet {
    fn from(signer: SigningKey) -> Self {
        let address = secret_key_to_address(&signer);
        Wallet { signer, address, chain_id: 1 }
    }
}

