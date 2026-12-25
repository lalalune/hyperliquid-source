#![forbid(unsafe_code)]
//! Validator signer lookup kept in another crate: #115 calls 0x36c8430 through the GOT.

pub struct Signers {
    pub keys: Vec<[u8; 20]>,
}

#[inline(never)]
pub fn is_signer(set: &Signers, user: &[u8; 20]) -> bool {
    set.keys.iter().any(|k| k == user)
}
