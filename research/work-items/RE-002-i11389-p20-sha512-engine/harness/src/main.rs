//! ed25519-consensus 2.1.0 VerificationKey::verify and verify_prehashed, compared with node 115
//! 0x169bd50 and 0x169bb20. The harness only gives the published crate a caller; the bodies are the
//! crate code as compiled with 4 codegen units and ThinLTO. Static analysis only; never run. MIT.
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let k: [u8; 32] = black_box([0u8; 32]);
    let s: [u8; 64] = black_box([0u8; 64]);
    let vk = ed25519_consensus::VerificationKey::try_from(k).unwrap();
    let sig = ed25519_consensus::Signature::from(s);
    black_box(vk.verify(&sig, black_box(b"msg")).is_ok());
}
