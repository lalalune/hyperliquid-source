//! Keccak-256 over an ABI-encoded preimage.
use crate::User;
use tiny_keccak::{Hasher, Keccak};

pub struct Hash(pub [u8; 32]);

impl Hash {
    pub fn first_20(self) -> User {
        let mut user = [0u8; 20];
        user.copy_from_slice(&self.0[..20]);
        User(user)
    }
}

pub fn keccak256<T: AsRef<[u8]>>(bytes: T) -> Hash {
    let mut out = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes.as_ref());
    hasher.finalize(&mut out);
    Hash(out)
}
