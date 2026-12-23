//! Defining crate: a nonce ring that checks its order while being decoded.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

#[derive(Deserialize)]
struct NonceSetDe(VecDeque<Nonce>);

/// A nonce.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Nonce(pub u64);

/// Nonces in strictly increasing order.
#[derive(Serialize, Deserialize)]
#[serde(from = "NonceSetDe")]
pub struct NonceSet(VecDeque<Nonce>);

// Not `#[inline]`: this crate inlines it before ThinLTO, other crates import it.
impl From<NonceSetDe> for NonceSet {
    fn from(NonceSetDe(nonces): NonceSetDe) -> Self {
        assert!(nonces.iter().is_sorted_by(|a, b| a < b), "nonce invariant");
        Self(nonces)
    }
}

/// Stand-in payload that gives the decoder several users.
#[derive(Deserialize)]
pub struct Holder {
    pub by_key: BTreeMap<u64, NonceSet>,
    pub list: Vec<NonceSet>,
}

pub fn decode_holder(bytes: &[u8]) -> Result<Holder, rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}

pub fn decode_set(bytes: &[u8]) -> Result<NonceSet, rmp_serde::decode::Error> {
    rmp_serde::from_slice(bytes)
}

/// A second user of the ring iterator. Without one, two registers swap.
pub fn encode_set(nonces: &NonceSet) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(nonces)
}
