// Build control for node #115 FDE 0x273fe80 (MIT): ecdsa 0.16 `SigningKey::<Secp256k1>::random`
// driven by `ThreadRng`, the shape of the only #115 caller (0x2e22690), which calls the draw out of line.
use k256::ecdsa::SigningKey;
use rand::rngs::ThreadRng;

#[inline(never)]
pub fn nonzero_instance() -> fn(&mut ThreadRng) -> SigningKey {
    SigningKey::random
}
