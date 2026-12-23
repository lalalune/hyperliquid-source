use ethers_core::k256::ecdsa::VerifyingKey;
use ethers_core::utils::public_key_to_address;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let b: &[u8] = black_box(&[2u8; 33]);
    if let Ok(k) = VerifyingKey::from_sec1_bytes(b) {
        println!("{:?} {:?}", public_key_to_address(&k), public_key_to_address(black_box(&k)));
    }
}
