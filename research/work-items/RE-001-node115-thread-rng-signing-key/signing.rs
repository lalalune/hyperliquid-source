// Clean-room probe for node #115 FDE 0x2e22690 (MIT): ecdsa 0.16.9 `SigningKey::<k256::Secp256k1>::random`
// driven by rand 0.8.5's `ThreadRng`, kept out of line by taking its address.
use k256::ecdsa::SigningKey;
use rand::rngs::ThreadRng;

#[inline(never)]
pub fn nonzero_instance() -> fn(&mut ThreadRng) -> SigningKey {
    SigningKey::random
}
