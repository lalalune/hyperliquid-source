use ripemd::{Digest, Ripemd160};

#[no_mangle]
pub fn probe(input: &[u8]) -> [u8; 20] {
    Ripemd160::digest(input).into()
}
