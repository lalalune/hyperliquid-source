#![no_std]
use crypto_common::{Block, Output};
use sha2::{Digest, Sha256};

const _: [(); 64] = [(); core::mem::size_of::<Block<Sha256>>()];
const _: [(); 32] = [(); core::mem::size_of::<Output<Sha256>>()];

#[no_mangle]
pub fn probe(_: &(), input: &[u8]) -> Output<Sha256> {
    Sha256::digest(input)
}
