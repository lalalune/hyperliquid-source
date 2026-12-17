//! `l1/src/nonce_set.rs`: the persisted nonce set is a strictly increasing `VecDeque<u64>`.
//!
//! Observations (node #115): the wire newtype is named `NonceSetDe` (10 bytes, `.rodata 0x5ffd73`
//! and `0x93eba4`), the invariant failure is `panic!("nonce invariant")` (`.rodata 0x7c958c`) at
//! `l1/src/nonce_set.rs:141:13` (`Location 0x6483ff8`).
use serde::Deserialize;
use std::collections::VecDeque;

#[derive(Deserialize)]
pub struct NonceSetDe(VecDeque<u64>);

#[derive(Deserialize)]
#[serde(from = "NonceSetDe")]
pub struct NonceSet(VecDeque<u64>);

impl From<NonceSetDe> for NonceSet {
    fn from(NonceSetDe(nonces): NonceSetDe) -> Self {
        assert!(nonces.iter().is_sorted_by(|a, b| a < b), "nonce invariant");
        Self(nonces)
    }
}

impl NonceSet {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
