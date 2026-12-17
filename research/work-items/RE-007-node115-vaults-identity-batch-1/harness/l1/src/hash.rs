//! Keccak-256 over an ABI-encoded preimage.
use crate::User;
use std::hint::black_box;
use tiny_keccak::{Hasher, Keccak};

/// `(tag, user, sub-account count, time in ms)`. As a flat tuple rustc places
/// the fields at +0x00, +0x20, +0x18 and +0x38, as the target does.
pub type AddressPreimage = (String, User, usize, u64);

/// ABI boundary for `0x44e8140`, which turns the tuple into four ABI tokens and
/// encodes them. Only the call signature is modelled; the body is a stub.
#[inline(never)]
pub(crate) fn abi_encode(preimage: AddressPreimage) -> Vec<u8> {
    if black_box(false) {
        panic!();
    }
    black_box(&preimage);
    black_box(Vec::new())
}

pub struct Hash(pub [u8; 32]);

impl Hash {
    pub fn first_20(self) -> User {
        let mut user = [0u8; 20];
        user.copy_from_slice(&self.0[..20]);
        user
    }
}

pub fn keccak256<T: AsRef<[u8]>>(bytes: T) -> Hash {
    let mut out = [0u8; 32];
    let mut hasher = Keccak::v256();
    hasher.update(bytes.as_ref());
    hasher.finalize(&mut out);
    Hash(out)
}
