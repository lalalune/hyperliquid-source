//! The multi-signature vector record of node #115 and its message-pack reader.
use serde::Deserialize;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use primitive_types::{H160, U256};

#[derive(Deserialize, Clone, Copy)]
pub struct Address(pub H160);
#[derive(Deserialize, Clone, Copy)]
pub struct User(pub Address);
#[derive(Deserialize, Clone, Copy)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub v: u8,
}
#[derive(Deserialize)]
pub struct UnvalidatedCollection<T>(pub T);
#[derive(Deserialize)]
pub struct UnvalidatedVec<T>(pub UnvalidatedCollection<Vec<T>>);

/// An action sent on behalf of a multi-signature user.
#[derive(Deserialize)]
pub struct MultiSigVecData {
    pub signature_chain_id: U256,
    pub multi_sig_user: User,
    pub signatures: UnvalidatedVec<Signature>,
    pub outer_signer: Address,
    #[serde(with = "serde_bytes")]
    pub inner_custom_vec: Vec<u8>,
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let b = black_box(a[0].as_bytes());
    let _ = black_box(rmp_serde::from_slice::<MultiSigVecData>(b));
    let _ = black_box(rmp_serde::from_slice::<Signature>(b));
}
