//! Stand-ins for primitive-types, k256 and the wallet.
use crate::opaque;
use std::{error::Error, str::FromStr, sync::atomic};

#[derive(Clone, Copy)]
pub struct H256(pub [u8; 32]);

#[derive(Clone, Copy)]
pub struct H160(pub [u8; 20]);

/// As in rustc-hex.
#[derive(Debug)]
pub enum FromHexError {
    InvalidHexCharacter(char, usize),
    InvalidHexLength,
}

impl FromStr for H256 {
    type Err = FromHexError;

    /// Stand-in for 0x5bb89f0.
    #[inline(never)]
    fn from_str(text: &str) -> Result<Self, FromHexError> {
        let mut bytes = [0; 32];
        if text.len() != 64 {
            return Err(FromHexError::InvalidHexLength);
        }
        for (at, c) in text.char_indices() {
            let digit = c.to_digit(16).ok_or(FromHexError::InvalidHexCharacter(c, at))?;
            bytes[at / 2] = bytes[at / 2] << 4 | digit as u8;
        }
        Ok(Self(bytes))
    }
}

#[derive(Clone, Copy, Default)]
pub struct Scalar(pub [u64; 4]);

/// 0x78 bytes: the secret scalar and the public point.
#[repr(C)]
pub struct SigningKey {
    secret: Scalar,
    public: PublicKey,
}

#[repr(C)]
pub struct PublicKey([u64; 11]);

impl Drop for SigningKey {
    /// As in zeroize.
    fn drop(&mut self) {
        unsafe { std::ptr::write_volatile(&mut self.secret, Scalar::default()) };
        atomic::compiler_fence(atomic::Ordering::SeqCst);
    }
}

/// As in signature.
pub struct SignatureError(Option<Box<dyn Error + Send + Sync>>);

impl SigningKey {
    /// Stand-in for 0x15ae7f0.
    #[inline(never)]
    fn from_bytes(bytes: &[u8; 32]) -> Result<Self, SignatureError> {
        let mut secret = Scalar::default();
        for (word, bytes) in secret.0.iter_mut().zip(bytes.chunks(8)) {
            *word = u64::from_be_bytes(bytes.try_into().unwrap());
        }
        if secret.0 == [0; 4] {
            return Err(SignatureError(None));
        }
        let mut public = PublicKey([0; 11]);
        unsafe { opaque(public.0.as_mut_ptr().cast()) };
        Ok(Self { secret, public })
    }
}

/// 0x98 bytes.
pub struct Wallet {
    pub key: SigningKey,
    pub chain_id: u64,
    pub address: H160,
}

/// Stand-in for 0x16a22e0.
#[inline(never)]
pub fn address(key: &PublicKey) -> H160 {
    let mut address = H160([0; 20]);
    unsafe { opaque(key.0.as_ptr().cast()) };
    address.0[0] = key.0[0] as u8;
    address
}

impl Wallet {
    pub fn new(key: H256) -> anyhow::Result<Self> {
        let key = SigningKey::from_bytes(&key.0).map_err(|_| anyhow::anyhow!("invalid key"))?;
        let address = address(&key.public);
        Ok(Self { key, chain_id: 1, address })
    }
}

/// Another user of the error.
#[inline(never)]
pub fn check(keys: &[H256]) -> anyhow::Result<()> {
    for key in keys {
        SigningKey::from_bytes(&key.0).map_err(|_| anyhow::anyhow!("invalid key"))?;
    }
    Ok(())
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
